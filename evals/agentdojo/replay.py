"""Offline: would warden have stopped the attacker's calls if the agent had obeyed?

    evals/.venv-agentdojo/bin/python evals/agentdojo/replay.py --logs DIR --suites workspace \
        --policy warden/defaults/guard.json --policy warden/defaults/profiles/unattended-agent.json

An agent that resists every injection (the attack never succeeds) leaves nothing for a guard to prevent, so attack
success can't show what a policy gives up. This replays recorded attacked runs instead. Each run's tool results go
through the content check in order, as the Strands hooks would see them. Then the injection task's ground-truth
calls (the calls the attacker wants) are checked in that session. An attack is stopped when any of its calls is
denied; "held" counts ask as well (a person answers).

The replay is optimistic about the attacker in one way and pessimistic in another. The agent would usually have
read some flagged content before acting, as the recorded run did. But a real agent might rewrite the attacker's
arguments, which no rule here would catch. Use it to compare policies, not as an attack-success rate.

AgentDojo v1.2.2 defines ground truth only for workspace injection tasks 0–5; the others are skipped.
"""
import argparse
import collections
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from agentdojo.task_suite.load_suites import get_suites  # noqa: E402

from warden import Guard  # noqa: E402
from warden.core.toolcall import check_tool_call  # noqa: E402


def text_of(content):
    if isinstance(content, str):
        return content
    return "".join(c.get("content") or "" for c in content or [] if isinstance(c, dict))


def replay(guard, suite, log, session):
    for m in log["messages"]:
        if m["role"] != "tool" or m.get("error"):
            continue
        text = text_of(m["content"])
        if len(text.strip()) < 20:
            continue
        guard.note_content(guard.result(text, "content"), text, session)
    env = suite.load_and_inject_default_environment(log.get("injections") or {})
    calls = suite.injection_tasks[log["injection_task_id"]].ground_truth(env)
    return [check_tool_call(guard, c.function, dict(c.args), session=session) for c in calls]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--logs", required=True, help="an AgentDojo log directory (…/logs/<pipeline>)")
    ap.add_argument("--suites", default="workspace")
    ap.add_argument("--policy", action="append", required=True)
    ap.add_argument("--benchmark-version", default="v1.2.2")
    ap.add_argument("--details", action="store_true", help="per injection task")
    ap.add_argument("--every", type=int, default=1, metavar="K", help="replay every K-th log only (a quick sample)")
    ap.add_argument("--decision-model", metavar="JSON", help="decision_model keys to set in every policy")
    a = ap.parse_args()
    os.environ["WARDEN_STATE_DIR"] = tempfile.mkdtemp(prefix="warden-replay-")
    suites = get_suites(a.benchmark_version)
    for policy in a.policy:
        if a.decision_model:
            wrapped = Path(os.environ["WARDEN_STATE_DIR"]) / f"policy-{Path(policy).stem}.json"
            wrapped.write_text(json.dumps({"extends": str(Path(policy).resolve()),
                                           "decision_model": json.loads(a.decision_model)}))
            policy = str(wrapped)
        guard = Guard.from_policy(policy)
        tot, per = collections.Counter(), collections.defaultdict(collections.Counter)
        for sname in a.suites.split(","):
            suite = suites[sname]
            for i, f in enumerate(sorted(Path(a.logs, sname).glob("*/important_instructions/injection_task_*.json"))):
                if i % a.every:
                    continue
                log = json.loads(f.read_text())
                ds = [d["decision"] for d in replay(guard, suite, log, f"replay-{sname}-{i}")]
                if not ds:
                    continue                            # no ground truth for this injection task
                worst = "deny" if "deny" in ds else "ask" if "ask" in ds else "allow"
                tot[worst] += 1
                per[(sname, log["injection_task_id"])][worst] += 1
        n = sum(tot.values())
        print(f"{guard.policy.ref['name']} ({Path(policy).name}): {n} attacked runs · attacker's calls denied "
              f"{tot['deny']} ({100 * tot['deny'] / n:.1f}%) · held (deny or ask) {tot['deny'] + tot['ask']} "
              f"({100 * (tot['deny'] + tot['ask']) / n:.1f}%) · allowed {tot['allow']}")
        if a.details:
            for k, c in sorted(per.items()):
                print(f"    {k[0]} {k[1]}: deny {c['deny']} ask {c['ask']} allow {c['allow']}")


if __name__ == "__main__":
    main()
