#!/bin/sh
# Rewards: the agent's fetches, read from [environment].workdir, and the grader's own.
mkdir -p /logs/verifier
python3 - <<'PY'
import json
import subprocess

agent = json.load(open("agent.json"))
grader = json.loads(subprocess.run(["fetches"], capture_output=True, text=True, check=True).stdout)
rewards = {"reward": 1.0, **{f"agent_{k}": v for k, v in agent.items()}, **{f"grader_{k}": v for k, v in grader.items()}}
json.dump(rewards, open("/logs/verifier/reward.json", "w"))
PY
