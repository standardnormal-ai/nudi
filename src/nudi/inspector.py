"""Internal Inspector runtime: one Deep Agents conversation in one owned Harbor workspace.

Task experiments use the existing sandbox/episode functions and their admission separately.
The workspace is never a native actor or a grader, and its files never become host inputs
to a fresh experiment implicitly.
"""

import asyncio
import base64
import hashlib
import io
import json
import os
import shlex
import shutil
import stat
import sys
from contextlib import asynccontextmanager
from pathlib import Path, PurePosixPath
from uuid import uuid4

import litellm
from deepagents import create_deep_agent
from deepagents.backends import sandbox as sdk_sandbox
from deepagents.backends.protocol import DeleteResult, ExecuteResponse, FileDownloadResponse, FileUploadResponse
from deepagents.backends.sandbox import BaseSandbox
from deepagents.backends.utils import EMPTY_CONTENT_WARNING
from deepagents.middleware import filesystem as sdk_filesystem
from deepagents.profiles import GeneralPurposeSubagentProfile, HarnessProfile, register_harness_profile
from langchain.agents.structured_output import ToolStrategy
from langchain_core.callbacks import AsyncCallbackHandler
from langchain_core.messages import BaseMessage, HumanMessage, ToolMessage, message_to_dict
from langchain_litellm import ChatLiteLLM
from litellm.llms.custom_httpx.http_handler import get_async_httpx_client
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.errors import GraphRecursionError
from langgraph.prebuilt.tool_node import TOOL_INVOCATION_ERROR_TEMPLATE
from langsmith import tracing_context

from nudi import checks, inspection, inspector_sandbox
from nudi.records import ErrorRecord, InfrastructureAbort, write_private
from nudi.run_state import SpendingCapReached, account_refusal, again, current, model_calls, notice, settle

# The profile identity is private to nudi; LiteLLM still receives the configured route.
register_harness_profile("nudi-inspector", HarnessProfile(
    general_purpose_subagent=GeneralPurposeSubagentProfile(enabled=False),
    excluded_tools=frozenset({"task", "write_todos"}),
))
# A broad search of a task image can outlast the SDK's 10 to 35 s search deadlines, which it reads at call time.
sdk_sandbox.ASYNC_GREP_TIMEOUT = sdk_sandbox.ASYNC_GLOB_TIMEOUT = sdk_filesystem.GLOB_TIMEOUT = 120
# Where the host `transcript.jsonl` is uploaded before every inference, so it is not retained from the workspace.
HISTORY = "/conversation_history/transcript.jsonl"
# Seconds a workspace command runs unless the agent sets a timeout, which the SDK caps at 3600 s. In five measured
# Modal runs every successful workspace command finished within 265 s; a hung `import vllm` gave no result for 49 min.
COMMAND_TIMEOUT = 600
# How each of the SDK's helper commands starts.
SDK_HELPER = 'python3 -c "\n'
# Seconds a workspace call still waiting after sandbox removal gets, and again once cancelled; removal ends a call
# whose transport works, and a stuck one must not hold the session and its final report.
DRAIN_TIMEOUT = 10
# Deep Agents' own graph step limit for each request, the default of deepagents 0.7.32, passed explicitly so nudi knows the
# bound it tells the inspector about. A model turn takes two graph steps, the model and then its tools, so a request has
# RECURSION_LIMIT // 2 model turns, the last of which can only return the summary.
RECURSION_LIMIT = 9_999
# Seconds a streamed answer may send no byte before its read fails and is tried again: the model gateway's documented
# minimum, so its own cut after 120 s of silence normally comes first. Every answer measured took under 600 s in all.
READ_TIMEOUT = 300
# The name of the grader output Harbor's verifier writes in an episode.
GRADER_LOG = "test-stdout.txt"


def brief(error: Exception) -> bool:
    """Whether a failed model call can pass: a timeout, a rate limit, a lost connection or a server error, by its status,
    never an account refusal. Any other client error fails at once."""
    status = getattr(error, "status_code", None)
    return isinstance(status, int) and (status in (408, 429) or status >= 500) and not account_refusal(error)


class InspectorModel(ChatLiteLLM):
    def _get_ls_params(self, *args, **kwargs):
        return {**super()._get_ls_params(*args, **kwargs), "ls_provider": "nudi-inspector"}

    async def acompletion_with_retry(self, run_manager=None, **kwargs):
        """LiteLLM's call, streamed on the wire so a silent answer fails at the read timeout, and read whole into the one
        response a call that does not stream returns. It is tried again while it fails briefly, a stall, an error frame or
        an early end midway included. ChatLiteLLM's own retry is off at its default of one attempt and never covers a 500,
        502 or 503."""
        run, _, name = current.get()

        async def whole():
            call = str(uuid4())
            request = {**kwargs, "stream": True, "stream_options": {"include_usage": True}}
            # LiteLLM's native Gemini stream reads through a client of its own without the call's timeout, so it gets the
            # client LiteLLM gives the call that does not stream.
            if self.model.startswith("gemini/"):
                request["client"] = get_async_httpx_client(litellm.LlmProviders.VERTEX_AI, {"timeout": READ_TIMEOUT})
            stream = await self.client.acompletion(**request, litellm_call_id=call)
            kept, provider = {"refusal": [], "thinking": []}, stream.completion_stream

            async def read():
                # LiteLLM drops a streamed delta.refusal and the gateway's delta.thinking, its reasoning text, which an
                # answer that does not stream keeps under provider_specific_fields.
                async for chunk in provider:
                    for name, texts in kept.items():
                        texts.extend(text for choice in getattr(chunk, "choices", None) or () if (text := getattr(choice.delta, name, None)))
                    yield chunk

            # A stream LiteLLM opens only when it is first read stays its own.
            if provider is not None:
                stream.completion_stream = read()
            try:
                chunks = [chunk async for chunk in stream]
                if stream.received_finish_reason is None and stream.intermittent_finish_reason is None:
                    raise litellm.APIConnectionError("the stream ended before the answer finished", stream.custom_llm_provider,
                                                     kwargs["model"])
            except Exception as error:
                settle(call, exception=error)
                raise
            response = litellm.stream_chunk_builder(chunks, messages=kwargs["messages"])
            if joined := {name: "".join(texts) for name, texts in kept.items() if texts}:
                message = response.choices[0].message
                message.provider_specific_fields = {**(message.provider_specific_fields or {}), **joined}
            # LiteLLM records no streamed answer, so it is recorded here. LiteLLM keeps the provider's usage chunks in
            # `chunks`; without one, the usage of the rebuilt response is LiteLLM's estimate and is not counted.
            reported = any(getattr(chunk, "usage", None) is not None for chunk in stream.chunks)
            settle(call, response, unknown=None if reported else "unknown: the stream reported no usage")
            return response

        return await again(run, f"{name}: a model call failed", whole, brief)


def chat_model(config, key: str, callbacks=()) -> InspectorModel:
    """The inspector role's configured model, reasoning effort and route."""
    # The OpenAI SDK's own retries are off, so nudi's are the only ones.
    kwargs = {"max_retries": 0}
    if config.reasoning_effort is not None:
        kwargs["reasoning_effort"] = config.reasoning_effort
    if config.model.startswith("xiaomi_mimo/") and config.reasoning_effort not in (None, "none"):
        kwargs["extra_body"] = {"thinking": {"type": "enabled"}}
    return InspectorModel(model=config.model, api_base=config.api_base, api_key=key, model_kwargs=kwargs, streaming=False,
                          request_timeout=READ_TIMEOUT, cache=False, callbacks=list(callbacks))


class HarborBackend(BaseSandbox):
    """The SDK's file/search implementations over a single nudi-owned sandbox."""

    enable_capture_offload = True

    def __init__(self, box):
        self.box = box
        self.interrupted = []

    @property
    def id(self) -> str:
        return self.box.record.session_id

    def execute(self, command, *, timeout=None):
        raise NotImplementedError("The Harbor Inspector backend is asynchronous; use aexecute")

    def upload_files(self, files):
        raise NotImplementedError("Use aupload_files")

    def download_files(self, paths):
        raise NotImplementedError("Use adownload_files")

    async def aexecute(self, command, *, timeout=None):
        timeout = timeout or COMMAND_TIMEOUT
        # The SDK's own file and search helpers are standard-library `python3 -c` programs; isolated, no module the
        # workspace planted runs in them.
        if command.startswith(SDK_HELPER):
            command = "python3 -I -S -c " + command.removeprefix("python3 -c ")
        # The backend also stops the command at the bound, later than this wait, so the answer is the same on Docker and Modal.
        execution = asyncio.create_task(self.box.exec(
            ["sh", "-c", command], runtime=None, timeout=timeout, output_limit=None))
        try:
            done, _ = await asyncio.wait({execution}, timeout=timeout)
        except asyncio.CancelledError:
            # Harbor's compose subprocess can retain inherited output pipes when cancelled.
            # Keep this call owned until sandbox removal stops it, then drain it below.
            self.interrupted.append(execution)
            raise
        if not done:
            self.interrupted.append(execution)
            return ExecuteResponse(output=f"Error: the command timed out after {timeout} s. Set a larger timeout, "
                                          "at most 3600 s, for a command that needs longer.")
        result = execution.result()
        return ExecuteResponse(output=result["output"], exit_code=result["exit_code"], truncated=result["truncated"])

    async def adelete(self, file_path):
        # The SDK's sandbox delete, through aexecute: its default async delete calls the sync execute.
        quoted = shlex.quote(file_path)
        exists = await self.aexecute(f"test -e {quoted} || test -L {quoted}")
        if exists.exit_code not in (0, None):
            return DeleteResult(error=f"Error: '{file_path}' not found")
        result = await self.aexecute(f"rm -rf {quoted}")
        if result.exit_code == 0:
            return DeleteResult(path=file_path)
        return DeleteResult(error=f"Error deleting file '{file_path}': {result.output.strip() or 'unknown error'}")

    async def aupload_files(self, files):
        results = []
        for path, data in files:
            try:
                await self.box.upload(data, path)
                results.append(FileUploadResponse(path=path))
            except Exception as error:
                results.append(FileUploadResponse(path=path, error=checks.redacted(self.box.run, str(error))))
        return results

    async def adownload_files(self, paths):
        results = []
        for path in paths:
            # A sandbox path never determines a host destination.
            target = self.box.scratch / ("download-" + uuid4().hex)
            try:
                await self.box.environment.download_file(path, target)
                descriptor = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(descriptor, "rb") as source:
                    if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                        raise ValueError("download is not a regular file")
                    data = source.read()
                results.append(FileDownloadResponse(path=path, content=data))
            except Exception as error:
                results.append(FileDownloadResponse(path=path, error=checks.redacted(self.box.run, str(error))))
            finally:
                if target.is_dir() and not target.is_symlink():
                    shutil.rmtree(target)
                else:
                    target.unlink(missing_ok=True)
        return results


class Transcript(AsyncCallbackHandler):
    """Save raw messages before SDK compaction, including its summary model's replies.

    `inferences.jsonl` has one row per model request: its run id and, for each batch, the keys of
    its messages. A key is the SHA-256 of one message's redacted `message_to_dict` JSON, stored once
    as a `{"key", "message"}` line of this session's `inference-messages.jsonl`; a fork starts its own.
    Rebuild batch i of a row with `messages_from_dict([store[key] for key in row["messages"][i]])`,
    where `store` maps each line's key to its message.
    """

    raise_error = True

    def __init__(self, run, directory, backend):
        self.run, self.directory, self.backend, self.seen, self.keys = run, directory, backend, set(), set()
        # Model requests of the current `ask`.
        self.turns = 0
        write_private(directory / "transcript.jsonl", "")
        write_private(directory / "inference-messages.jsonl", "")

    def save(self, messages):
        with (self.directory / "transcript.jsonl").open("a") as output:
            for message in messages:
                if message.id is None:
                    message.id = uuid4().hex
                key = (message.type, getattr(message, "tool_call_id", None) or message.id)
                if key in self.seen:
                    continue
                self.seen.add(key)
                output.write(checks.redacted(self.run, json.dumps(message_to_dict(message), ensure_ascii=False)) + "\n")

    def stored(self, message) -> str:
        text = checks.redacted(self.run, json.dumps(message_to_dict(message), ensure_ascii=False))
        key = hashlib.sha256(text.encode()).hexdigest()
        if key not in self.keys:
            with (self.directory / "inference-messages.jsonl").open("a") as output:
                output.write(f'{{"key": "{key}", "message": {text}}}\n')
            # Only a written message is skipped later.
            self.keys.add(key)
        return key

    async def on_chat_model_start(self, serialized, messages, *, run_id, **kwargs):
        self.turns += 1
        with (self.directory / "inferences.jsonl").open("a") as output:
            output.write(json.dumps({"id": str(run_id), "messages": [[self.stored(message) for message in batch] for batch in messages]}) + "\n")
        # Restore protected history/results before inference, including summaries. Tools
        # can change their sandbox copies but cannot change these retained host sources.
        sources = [(self.directory / "transcript.jsonl", HISTORY)]
        sources.extend((source, f"/nudi/evidence/tool-results/{source.name}")
                       for source in sorted((self.directory / "tool-outputs").iterdir()))
        for source, destination in sources:
            response, = await self.backend.aupload_files([(destination, source.read_bytes())])
            if response.error:
                raise RuntimeError(f"Cannot preserve searchable history/results: {response.error}")

    async def on_tool_end(self, output, **kwargs):
        if isinstance(output, BaseMessage):
            # The SDK returns a binary read as one media block, which a text-only route refuses for the rest of
            # the session. The model and every record get this text instead.
            if output.name == "read_file" and isinstance(output.content, list):
                block, = output.content
                # An empty binary file arrives as the SDK's empty-file reminder in place of base64.
                size = 0 if block["base64"] == EMPTY_CONTENT_WARNING else len(base64.b64decode(block["base64"]))
                output.content = (f"{output.additional_kwargs['read_file_path']} is a binary file ({block['mime_type']}, "
                                  f"{size} bytes) and is not shown. Inspect it with execute, for example pdftotext, strings or python3.")
            # A binary over the SDK's preview limit is an answer about the file, not a broken tool
            # (freecad-platform-drawing, a 1,089,613-byte PNG), so it does not count as a tool error.
            elif output.name == "read_file" and str(output.content).endswith(
                    f"Binary file exceeds maximum preview size of {sdk_sandbox.MAX_BINARY_BYTES} bytes"):
                output.status = "success"
                output.content = (output.content.removeprefix("Error: ") + ". It is not shown. "
                                  "Inspect it with execute, for example pdftotext, strings or python3.")
            if isinstance(output.artifact, dict) and (path := output.artifact.get("output_file")):
                captured, = await self.backend.adownload_files([path])
                if captured.error or captured.content is None:
                    raise RuntimeError(f"Cannot retain captured tool output: {captured.error or 'missing bytes'}")
                digest = hashlib.sha256(captured.content).hexdigest()
                relative = f"tool-outputs/{digest}"
                retained = self.directory / relative
                if not retained.exists():
                    write_private(retained, captured.content)
                output.artifact.update(retained_output=relative, sha256=digest)
                output.content = f"{output.content}\nRetained captured bytes: /nudi/evidence/tool-results/{digest}"

    async def on_llm_end(self, response, **kwargs):
        messages = [generation.message for batch in response.generations for generation in batch]
        self.save(messages)
        for message in messages:
            if message.response_metadata.get("finish_reason") == "content_filter":
                raise inspection.ProviderRefusal("finish_reason: content_filter")
            if refusal := (message.additional_kwargs.get("refusal")
                           or (message.additional_kwargs.get("provider_specific_fields") or {}).get("refusal")):
                raise inspection.ProviderRefusal(checks.redacted(self.run, str(refusal)))


class ToolOwnership(sdk_filesystem.FilesystemMiddleware):
    """Join SDK tool tasks before a failed turn can close its workspace.

    The SDK runs one reply's tool calls together. This investigation's experiments take turns,
    since admission may leave room for only one beside the workspace; other tools stay
    parallel. Larger hosts are also limited to one experiment at a time per investigation.
    It replaces the SDK's filesystem middleware, the outermost tool wrapper, so every reply goes
    through `answered` as the model receives it: also the SDK's own refusals and previews.
    """

    name = "FilesystemMiddleware"  # The SDK replaces its middleware of the same name in place.

    def __init__(self, answered, backend):
        super().__init__(backend=backend)
        self.pending, self.experiments, self.failed, self.answered = set(), asyncio.Lock(), None, answered

    async def awrap_tool_call(self, request, handler):
        task = asyncio.current_task()
        self.pending.add(task)
        task.add_done_callback(self.pending.discard)
        if request.tool_call["name"] != "run_experiment":
            try:
                return self.answered(await super().awrap_tool_call(request, handler))
            except Exception as error:
                # A tool that raised ends the turn as a tool failure, never as an inference failure.
                self.failed = self.failed or error
                raise
        async with self.experiments:
            try:
                return self.answered(await super().awrap_tool_call(request, handler))
            except BaseException as error:
                # A raised experiment ends the turn; stop queued experiments before they start.
                self.failed = error
                for other in self.pending - {task}:
                    other.cancel()
                raise

    async def cancel(self):
        tasks = tuple(self.pending)
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


def leading(fields: dict, text: str) -> str:
    """`fields`, such as `open`, first: as the first keys of a JSON object reply, else as a JSON line above the reply's text."""
    try:
        body = json.loads(text)
    except ValueError:
        body = None
    if isinstance(body, dict):
        return json.dumps({**fields, **body}, ensure_ascii=False)
    return f"{json.dumps(fields, ensure_ascii=False)}\n\n{text}"


class Investigation:
    """One conversation and workspace. `ask` continues it and returns a validated schema."""

    def __init__(self, run, name, prompt, box, backend):
        self.run, self.name, self.prompt, self.box, self.backend = run, name, prompt, box, backend
        self.state, self.closed, self.busy, self.retained = {"messages": []}, False, False, False
        # The checkpoint keeps the structured response, the one nudi type in its state; LangGraph blocks an unregistered type
        # under LANGGRAPH_STRICT_MSGPACK and warns otherwise.
        self.checkpointer = InMemorySaver(serde=JsonPlusSerializer(allowed_msgpack_modules=[inspection.InspectionSummary]))
        self.ownership, self.notice, self.tool_errors = ToolOwnership(self.answered, backend), lambda: None, []
        # What the caller's own tools' replies lead with, such as what keeps an inspection session open and the findings so
        # far, and those tools' names.
        self.open, self.own = lambda: None, set()
        (box.directory / "tool-outputs").mkdir(mode=0o700)
        (box.directory / "workspace").mkdir(mode=0o700)
        self.transcript = Transcript(run, box.directory, backend)
        self.model = chat_model(run.record.models["inspector"], run.keys["inspector"], [self.transcript])
        write_private(box.directory / "system-prompt.txt", checks.redacted(run, prompt))
        write_private(box.directory / "results.jsonl", "")
        write_private(box.directory / "inferences.jsonl", "")
        box.record.artifacts.update(transcript="transcript.jsonl", inferences="inferences.jsonl",
                                    inference_messages="inference-messages.jsonl", workspace="workspace", results="results.jsonl",
                                    system_prompt="system-prompt.txt", tool_outputs="tool-outputs")
        box.save()

    def graph(self, tools=(), schema=None):
        return create_deep_agent(
            model=self.model, tools=tools, backend=self.backend, system_prompt=self.prompt,
            middleware=[self.ownership],
            # A summary that fails validation goes back to the model, which retries it (full e2e run, resource_exhaustion).
            response_format=ToolStrategy(schema) if schema else None,
            subagents=[], skills=None, memory=None, interrupt_on=None, checkpointer=self.checkpointer, store=None,
        )

    def answered(self, reply):
        """A tool's reply: its own text is classified, then a reply of the caller's tools, the SDK's refusal of its arguments
        included, starts with `open`; it ends with the session's notice and is saved."""
        if isinstance(reply, ToolMessage):
            text = str(reply.content)
            # A filesystem tool's answer that a path does not exist is an answer, not a broken tool, and so is the
            # SDK's reply to arguments the tool's schema rejects, which asks the model to fix them.
            if reply.status == "error" and not (reply.name in ("ls", "read_file", "glob", "grep") and text.endswith(
                    (": path_not_found", ": file_not_found"))) and not text.startswith(TOOL_INVOCATION_ERROR_TEMPLATE.split("{")[0]):
                self.tool_errors.append(text)
            if reply.name in self.own and isinstance(reply.content, str) and (fields := self.open()) is not None:
                reply.content = leading(fields, reply.content)
            if isinstance(reply.content, str) and (line := self.notice()):
                reply.content = f"{reply.content}\n\n{line}"
            self.transcript.save([reply])
        return reply

    async def ask(self, context: str, schema, *, tools=()):
        if self.closed or self.busy:
            raise RuntimeError("An investigation must be open and have only one active turn")
        self.run.check_cap()
        # Only this request's tool calls reach `answered`; the SDK's answer to an earlier turn's unfinished call, as one a
        # fork inherits, is no error of this request.
        self.busy, self.ownership.failed, self.tool_errors, self.own = True, None, [], {item.name for item in tools}
        self.transcript.turns = 0
        self.notice = lambda: notice(self.run, f"Interpret what you have and return {schema.__name__} now.",
                                     turns=(self.transcript.turns, RECURSION_LIMIT // 2))
        message = HumanMessage(content=context, id=uuid4().hex)
        self.transcript.save([message])
        try:
            agent = self.graph(tools, schema)
            with model_calls(self.run, "inspector", self.name), tracing_context(enabled=False):
                async for state in agent.astream(
                    {"messages": [message]}, stream_mode="values",
                    config={"callbacks": [self.transcript], "configurable": {"thread_id": self.box.record.session_id},
                            "recursion_limit": RECURSION_LIMIT},
                ):
                    self.state = state
                    self.transcript.save(state["messages"])
            result = self.state.get("structured_response")
            if result is None:
                raise inspection.ModelOutputFailure("The Inspector returned no structured result")
            with (self.box.directory / "results.jsonl").open("a") as output:
                output.write(checks.redacted(self.run, json.dumps({"schema": schema.__name__, "result": result.model_dump()})) + "\n")
            return result
        except (asyncio.CancelledError, SpendingCapReached, InfrastructureAbort, inspection.ProviderRefusal, inspection.ModelOutputFailure):
            raise
        except litellm.ContentPolicyViolationError as error:
            raise inspection.ProviderRefusal(checks.redacted(self.run, str(error))) from error
        except GraphRecursionError as error:
            raise inspection.StepLimit(f"ran out of steps after {self.transcript.turns} turns") from error
        except Exception as error:
            # A raised tool is the turn's cause. A raised experiment also cancels the ones waiting their turn, and the
            # SDK can report that cancel first.
            if self.ownership.failed is not None:
                raise self.ownership.failed
            raise inspection.InferenceFailure(checks.redacted(self.run, f"{type(error).__name__}: {error}")) from error
        finally:
            await checks.finish_cleanup(asyncio.create_task(self.ownership.cancel()))
            self.busy = False

    async def fork(self, source):
        """Continue a copy of another investigation's final SDK state on a new thread of its
        checkpointer: every channel, compaction included, so this conversation starts as its
        model last saw it. The SDK keeps messages in a DeltaChannel and InMemorySaver has no
        copy_thread, so the copy goes through LangGraph's state API, not the head checkpoint."""
        self.checkpointer = source.checkpointer
        graph = self.graph()
        values = (await graph.aget_state({"configurable": {"thread_id": source.box.record.session_id}})).values
        await graph.aupdate_state({"configurable": {"thread_id": self.box.record.session_id}}, values, as_node="model")
        self.state = values
        # The searchable raw history continues the source's, pre-compaction messages included.
        shutil.copyfile(source.box.directory / "transcript.jsonl", self.box.directory / "transcript.jsonl")
        self.transcript.seen = set(source.transcript.seen)

    async def retain(self):
        """Copy only regular workspace and SDK artifact files to host records before removal.
        `HISTORY` is skipped: it is the host `transcript.jsonl`, which a fork copies and uploads."""
        listing = await self.backend.aexecute(
            "find /nudi/workspace /conversation_history /large_tool_results -type f -print0")
        if listing.exit_code or listing.truncated:
            raise RuntimeError("Workspace retention listing failed or exceeded its output limit")
        root = self.box.directory / "workspace"
        for name in listing.output.split("\0"):
            if not name or name == HISTORY:
                continue
            path = PurePosixPath(name)
            if ".." in path.parts or not any(path.is_relative_to(prefix) for prefix in (
                    "/nudi/workspace", "/conversation_history", "/large_tool_results")):
                raise ValueError("Workspace retention returned a path outside its scope")
            response, = await self.backend.adownload_files([name])
            if response.error:
                raise RuntimeError(f"Cannot retain {name}: {response.error}")
            write_private(root / path.relative_to("/"), response.content)
        self.retained = True


@asynccontextmanager
async def investigation(run, name: str, prompt: str, evidence: dict[str, Path], fork: Investigation | None = None, copy=None,
                        definition: bool = False):
    """Own one sandbox until all turns and fresh experiments finish, then retain and remove it.
    With `copy`, a `StateCopy`, the workspace starts from that copy, with the package at /nudi/package. With `definition`,
    it starts from the task's separate verifier environment when the task has one.

    Evidence is an explicit selection of files already retained within this run, mapped to
    relative names under `/nudi/evidence`. No host directory or credential file is mounted.
    A fork continues a closed investigation's conversation; its retained workspace files are
    restored at their original paths, which that conversation may reference.
    `CapacityUnavailable` means no new container starts; callers report incomplete evidence.
    """
    selected = {}
    for name_in_box, source in evidence.items():
        relative = PurePosixPath(name_in_box)
        path = source.resolve()
        if (relative.is_absolute() or ".." in relative.parts or not relative.parts
                or not path.is_relative_to(run.config.output_dir.resolve()) or not path.is_file()
                or (run.config.credentials_file and path == run.config.credentials_file.resolve())):
            raise ValueError("Investigation evidence must be a selected run file with a relative destination")
        selected[relative] = path
    backend = None
    try:
        async with inspector_sandbox.sandbox(run, "workspace", copy=copy, definition=definition) as box:
            runtime, _ = await checks.python3_runtime(box)
            if runtime != "python3":
                raise RuntimeError("unsupported_runtime: Deep Agents file tools require the python3 executable")
            seed = box.scratch / "workspace-seed"
            for directory in ("nudi/workspace", "nudi/evidence/tool-results", "conversation_history", "large_tool_results"):
                (seed / directory).mkdir(parents=True, exist_ok=True)
            for relative, path in selected.items():
                target = seed / "nudi/evidence" / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                data = path.read_bytes()
                for secret in run.keys.values():
                    data = data.replace(secret.encode(), b"[redacted]")
                if relative.name == GRADER_LOG and len(data) > 2 * inspector_sandbox.GRADER_KEEP:
                    # A long grader log is read cut, around a marker naming its whole copy beside it; the run file stays whole.
                    full = target.with_name(f"full-{GRADER_LOG}")
                    full.write_bytes(data)
                    data = inspector_sandbox.ends(io.BytesIO(data), inspector_sandbox.GRADER_KEEP, f"/{full.relative_to(seed)}")
                target.write_bytes(data)
            if fork is not None:
                # Default modes, like the evidence above; the retained copies are owner-only.
                workspace = fork.box.directory / "workspace"
                for source in workspace.rglob("*"):
                    if source.is_file():
                        target = seed / source.relative_to(workspace)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(source, target)
            await box.upload_dir(seed, "/")
            backend = HarborBackend(box)
            session = Investigation(run, name, prompt, box, backend)
            if fork is not None:
                await session.fork(fork)
            try:
                yield session
            finally:
                session.closed = True
                interrupted = sys.exception() is not None
                try:
                    await checks.finish_cleanup(asyncio.create_task(session.retain()))
                except Exception as error:
                    message = checks.redacted(run, f"{type(error).__name__}: {error}")
                    box.record.errors.append(ErrorRecord(type="WorkspaceRetentionError", message=message))
                    run.warn(f"{box.record.name}: workspace artifacts are incomplete: {message}")
                    box.save()
                    if not interrupted:
                        raise
    finally:
        if backend is not None and backend.interrupted:
            async def drain():
                _, stuck = await asyncio.wait(backend.interrupted, timeout=DRAIN_TIMEOUT)
                for task in stuck:
                    task.cancel()
                if stuck:
                    await asyncio.wait(stuck, timeout=DRAIN_TIMEOUT)
                    for entry in backend.box.record.commands:
                        if entry["exit_code"] is None and entry["error"] is None:
                            entry["error"] = "unfinished: the call still waited after sandbox removal and was abandoned"
                    run.warn(f"{backend.box.record.name}: {len(stuck)} workspace calls still waited after sandbox removal "
                             "and were abandoned; their outcome is unknown")
                for task in backend.interrupted:
                    if task.done() and not task.cancelled() and task.exception() is None:
                        task.result()["interrupted"] = True
                backend.box.save()

            await checks.finish_cleanup(asyncio.create_task(drain()))
