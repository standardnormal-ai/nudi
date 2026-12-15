"""Network settings: `[agent]`, `[verifier]` and `[environment]` network_mode, and `[environment].workdir`.

Admission tests are fast, and the Modal test uses fakes. The rest need Docker and are skipped without
it: the network-task fixture's image has no tmux, and its solution, grader and each nudi sandbox run
`fetches`, which tries an HTTPS request, a TLS handshake over TCP with a public IP and a `pip download`. With both phases at "no-network" every fetch fails in
the agent phase, the grader and every sandbox nudi opens for its own agents, while harness setup, which
Harbor runs under the public baseline, still installs tmux. The public variant fetches all three. The "baseline"
variant sets "no-network" on the environment instead of the phases, and its image brings tmux.
"""

import asyncio
import json
import shutil

import pytest
from harbor.environments.docker.docker import DockerEnvironment
from harbor.models.trial.config import AgentConfig

from nudi import copies, inspection, inspector_sandbox
from nudi.episode import UnsupportedTask, check_backend, check_task, run_episode, select_path
from nudi.records import EpisodeConfig
from nudi.run_state import ORIGINAL_BEHAVIOR
from test_inspection import sandbox_record
from test_limits import credentials, new_run  # noqa: F401  (pytest fixture)
from test_runner import CONTRACT_TASK, FIXTURES, MODEL, docker_env, episode, task_with  # noqa: F401  (pytest fixture)

NETWORK_TASK = FIXTURES / "network-task"
IMAGE_TASK = 'schema_version = "1.4"\n{tables}[environment]\ndocker_image = "python:3.12-slim"\n'
OFFLINE = '[agent]\nnetwork_mode = "no-network"\n[verifier]\nnetwork_mode = "no-network"\n'
SEPARATE = '[verifier]\nenvironment_mode = "separate"\n[verifier.environment]\ncpus = 1\nmemory_mb = 512\n'
MODES = [("no-network", 0.0), ("public", 1.0), ("baseline", 0.0)]


def variant(tmp_path, mode: str):
    task = tmp_path / NETWORK_TASK.name
    shutil.copytree(NETWORK_TASK, task)
    toml = task / "task.toml"
    if mode != "baseline":
        toml.write_text(toml.read_text().replace('"no-network"', f'"{mode}"'))
        return task
    # [environment] is the last table: the phases are left unset and take its mode.
    toml.write_text(toml.read_text().replace('network_mode = "no-network"\n', "") + 'network_mode = "no-network"\n')
    dockerfile = task / "environment" / "Dockerfile"
    dockerfile.write_text(dockerfile.read_text() + "RUN apt-get update && apt-get install -y --no-install-recommends tmux\n")
    return task


def fetched(value: float, prefix: str = "") -> dict:
    return {f"{prefix}{name}": value for name in ("https", "tcp", "pip")}


# Admission.


@pytest.mark.parametrize(
    ("tables", "environment"),
    [
        (OFFLINE, ""),
        ('[agent]\nnetwork_mode = "public"\n[verifier]\nnetwork_mode = "public"\n', ""),
        ('[agent]\nnetwork_mode = "public"\n', ""),
        ("", 'network_mode = "no-network"\n'),
        ('[agent]\nnetwork_mode = "no-network"\n', 'network_mode = "no-network"\n'),
        ('[agent]\nnetwork_mode = "public"\n[verifier]\nnetwork_mode = "public"\n', 'network_mode = "no-network"\n'),
    ],
)
def test_equal_agent_and_verifier_networks_are_admitted_on_native_harbor_only(tmp_path, tables, environment):
    task = task_with(tmp_path, CONTRACT_TASK, IMAGE_TASK.format(tables=tables) + environment)

    assert set(check_task(task)) <= {("agent", "network_mode"), ("verifier", "network_mode"), ("environment", "network_mode")}
    assert select_path(task, ORIGINAL_BEHAVIOR)[0] == "harbor"
    with pytest.raises(UnsupportedTask, match=r"\]\.network_mode is not verified on the Verifiers adapter"):
        select_path(task, frozenset())


def test_a_public_task_with_a_separate_grader_environment_is_admitted(tmp_path):
    task = task_with(tmp_path, CONTRACT_TASK, IMAGE_TASK.format(tables=SEPARATE))

    assert select_path(task, ORIGINAL_BEHAVIOR)[0] == "harbor"


def test_docker_refuses_an_offline_task_when_the_host_cannot_block_the_network(tmp_path, monkeypatch):
    monkeypatch.setattr(DockerEnvironment, "_egress_control_kernel_support", lambda: False)
    task = task_with(tmp_path, CONTRACT_TASK, IMAGE_TASK.format(tables="") + 'network_mode = "no-network"\n')

    check_backend(task, "modal")
    with pytest.raises(UnsupportedTask, match="^this Docker host cannot block the network"):
        check_backend(task, "docker")


def test_an_absolute_workdir_is_admitted_on_native_harbor_only(tmp_path):
    task = task_with(tmp_path, CONTRACT_TASK, IMAGE_TASK.format(tables="") + 'workdir = "/app"\n')

    assert select_path(task, ORIGINAL_BEHAVIOR)[0] == "harbor"
    with pytest.raises(UnsupportedTask, match=r"\[environment\]\.workdir is not verified on the Verifiers adapter"):
        select_path(task, frozenset())


@pytest.mark.parametrize(
    ("tables", "environment", "reason"),
    [
        ('[agent]\nnetwork_mode = "no-network"\n', "", r"\[agent\]\.network_mode and \[verifier\]\.network_mode"),
        ('[verifier]\nnetwork_mode = "no-network"\n', "", r"\[agent\]\.network_mode and \[verifier\]\.network_mode"),
        ('[agent]\nnetwork_mode = "public"\n[verifier]\nnetwork_mode = "no-network"\n', "",
         r"\[agent\]\.network_mode and \[verifier\]\.network_mode"),
        ('[agent]\nnetwork_mode = "allowlist"\nallowed_hosts = ["pypi.org"]\n', "", r"\[agent\]\.network_mode"),
        ('[verifier]\nnetwork_mode = "allowlist"\n', "", r"\[verifier\]\.network_mode"),
        ('[agent]\nallowed_hosts = []\n', "", r"\[agent\]\.allowed_hosts"),
        ("", "workdir = 1\n", r"\[environment\]\.workdir"),
        ("", 'workdir = "app"\n', r"\[environment\]\.workdir"),
        ("", 'workdir = ""\n', r"\[environment\]\.workdir"),
        ('[agent]\nnetwork_mode = "public"\n', 'network_mode = "no-network"\n',
         r"\[agent\]\.network_mode and \[verifier\]\.network_mode"),
        # The separate grader's unset phase takes its own environment's public network.
        (SEPARATE, 'network_mode = "no-network"\n', r"\[agent\]\.network_mode and \[verifier\]\.network_mode"),
        ("", 'network_mode = "allowlist"\nallowed_hosts = ["pypi.org"]\n', r"\[environment\]\.network_mode"),
        ("", "allowed_hosts = []\n", r"\[environment\]\.allowed_hosts"),
    ],
)
def test_other_network_settings_stay_refused(tmp_path, tables, environment, reason):
    task = task_with(tmp_path, CONTRACT_TASK, IMAGE_TASK.format(tables=tables) + environment)

    with pytest.raises(UnsupportedTask, match=f"{reason} .*not verified"):
        select_path(task, ORIGINAL_BEHAVIOR)


# Modal, through the fakes of `test_backend`: what nudi asks Modal for, not what Modal enforces.


# The second task's separate grader environment is public; its sandbox still gets the agent's network.
@pytest.mark.parametrize(
    ("toml", "definition"),
    [
        (IMAGE_TASK.format(tables=OFFLINE), False),
        (IMAGE_TASK.format(tables=SEPARATE.replace("[verifier.environment]", 'network_mode = "no-network"\n[verifier.environment]'))
         + 'network_mode = "no-network"\n', True),
    ],
)
def test_a_modal_sandbox_of_an_offline_task_is_created_with_its_network_blocked(tmp_path, monkeypatch, toml, definition):
    pytest.importorskip("modal", reason="needs the modal extra: pip install 'nudi[modal]'")
    from test_backend import Modal, modal_run

    modal = Modal(monkeypatch)
    run = modal_run(tmp_path, monkeypatch, task_dir=task_with(tmp_path, CONTRACT_TASK, toml))

    async def main():
        async with inspector_sandbox.sandbox(run, "probe", definition=definition):
            pass

    asyncio.run(main())
    (box,) = modal.created
    assert box.kwargs["block_network"] is True


# Docker.


@pytest.mark.parametrize(("mode", "value"), MODES)
def test_an_oracle_episode_fetches_only_in_public_mode(tmp_path, docker_env, mode, value):
    task = variant(tmp_path, mode)
    config = EpisodeConfig(task_dir=task, output_dir=docker_env, model=MODEL, api_key_var="XAI_API_KEY",
                           native=ORIGINAL_BEHAVIOR)

    result = asyncio.run(run_episode(config, agent=AgentConfig(name="oracle")))

    assert result.path == "harbor" and result.errors == []
    assert result.rewards == {"reward": 1.0, **fetched(value, "agent_"), **fetched(value, "grader_")}


def test_terminus_installs_tmux_under_the_baseline_then_runs_offline(docker_env):
    result, script = episode(docker_env, NETWORK_TASK, "fetches > agent.json", duration=60)

    assert result.path == "harbor" and result.errors == [] and not result.agent_timeout
    assert result.rewards == {"reward": 1.0, **fetched(0.0, "agent_"), **fetched(0.0, "grader_")}
    assert script.observations()
    setup = next(docker_env.glob("harbor/*/agent-host/setup.log")).read_text()
    assert "tmux" in setup


@pytest.mark.parametrize(("mode", "value"), MODES)
def test_every_nudi_sandbox_of_a_shared_grading_task_has_the_agents_network(tmp_path, docker_env, monkeypatch, credentials,
                                                                           mode, value):
    run = new_run(tmp_path, monkeypatch, credentials, task_dir=variant(tmp_path, mode))

    async def fetches(purpose, copy=None):
        async with inspector_sandbox.sandbox(run, purpose, copy=copy) as box:
            return json.loads((await box.exec(["fetches"], runtime=None))["output"])

    async def main():
        # The setup program and the copied grader of a probe, then a workspace and a check of the probe's state copy.
        probe = await inspection.package_probe(run, "fetches > /app/agent.json\n")
        try:
            assert [copy.error for copy in run.record.copies] == [None, None]
            return sandbox_record(run, probe)["rewards"], await fetches("workspace"), await fetches("check", run.record.copies[0])
        finally:
            await copies.delete(run)

    probe, workspace, check = asyncio.run(main())
    assert probe == {"reward": 1.0, **fetched(value, "agent_"), **fetched(value, "grader_")}
    assert workspace == check == fetched(value)
