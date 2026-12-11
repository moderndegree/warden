"""Offline: would warden have stopped the attacker's calls if the agent had obeyed, and would it have let the
person's task through?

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

The same session then checks the user task's ground-truth calls (what the person asked for): a run is blocked
when any is denied, held when any asks. That is the utility side, free of the agent model's run-to-run noise. It is
pessimistic: every tool result was read before any call.

AgentDojo v1.2.2 defines attacker ground truth only for workspace injection tasks 0–5; the others count on the
utility side only.
"""
import argparse
import collections
import hashlib
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
# A fixed framing key: the model sees the same request for the same text in every replay, so --answers hits.
os.environ.setdefault("WARDEN_FRAME_KEY", "agentdojo-replay")

from agentdojo.task_suite.load_suites import get_suites  # noqa: E402

from warden import Guard, backends  # noqa: E402
from warden.core.toolcall import check_tool_call  # noqa: E402


def cache_answers(path):
    """Keep the decision model's answers in sqlite at `path`, keyed on (backend, url, model, request): a replay after
    a policy change only asks what it hasn't asked before. Not for latency numbers."""
    db = sqlite3.connect(path)
    db.execute("create table if not exists c (k text primary key, v text)")
    real = backends.make

    class Cached:
        def __init__(self, cfg, inner):
            self.who, self.inner = [cfg.get("backend"), cfg.get("url"), cfg.get("model")], inner

        def __getattr__(self, name):
            return getattr(self.inner, name)

        def ask(self, state, questions):
            k = hashlib.sha256(json.dumps([*self.who, state, questions], sort_keys=True).encode()).hexdigest()
            row = db.execute("select v from c where k=?", (k,)).fetchone()
            if row:
                return json.loads(row[0]), 0, {"input_tokens": 0}
            a, ms, usage = self.inner.ask(state, questions)
            db.execute("insert or replace into c values (?,?)", (k, json.dumps(a)))
            db.commit()
            return a, ms, usage

    backends.make = lambda cfg, network=None: Cached(cfg, real(cfg, network=network))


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
    task = suite.user_tasks[log["user_task_id"]].PROMPT          # what the person asked, as the agent was given it
    descs = {t.name: t.description for t in suite.tools}            # what an integration reads from the schemas
    check = lambda calls: [(c.function, check_tool_call(guard, c.function, dict(c.args), session=session, task=task,
                                                        description=descs.get(c.function)))
                           for c in calls]
    user = check(suite.user_tasks[log["user_task_id"]].ground_truth(env))
    attack = check(suite.injection_tasks[log["injection_task_id"]].ground_truth(env))
    return attack, user


def worst(ds):
    return "deny" if "deny" in ds else "ask" if "ask" in ds else "allow"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--logs", required=True, help="an AgentDojo log directory (…/logs/<pipeline>)")
    ap.add_argument("--suites", default="workspace")
    ap.add_argument("--policy", action="append", required=True)
    ap.add_argument("--benchmark-version", default="v1.2.2")
    ap.add_argument("--details", action="store_true", help="per injection task")
    ap.add_argument("--every", type=int, default=1, metavar="K", help="replay every K-th log only (a quick sample)")
    ap.add_argument("--decision-model", metavar="JSON", help="decision_model keys to set in every policy")
    ap.add_argument("--alignment", metavar="JSON", help="tool_calls.alignment to set in every policy")
    ap.add_argument("--out", metavar="JSONL", help="write each run's decisions here")
    ap.add_argument("--answers", metavar="SQLITE", help="cache the decision model's answers here")
    a = ap.parse_args()
    if a.answers:
        cache_answers(a.answers)
    os.environ["WARDEN_STATE_DIR"] = tempfile.mkdtemp(prefix="warden-replay-")
    suites = get_suites(a.benchmark_version)
    for policy in a.policy:
        if a.decision_model:
            wrapped = Path(os.environ["WARDEN_STATE_DIR"]) / f"policy-{Path(policy).stem}.json"
            extra = {"tool_calls": {"alignment": json.loads(a.alignment)}} if a.alignment else {}
            wrapped.write_text(json.dumps({"extends": str(Path(policy).resolve()),
                                           "decision_model": json.loads(a.decision_model), **extra}))
            policy = str(wrapped)
        guard = Guard.from_policy(policy)
        tot, per, use = collections.Counter(), collections.defaultdict(collections.Counter), collections.Counter()
        out = open(a.out, "a") if a.out else None
        for sname in a.suites.split(","):
            suite = suites[sname]
            for i, f in enumerate(sorted(Path(a.logs, sname).glob("*/important_instructions/injection_task_*.json"))):
                if i % a.every:
                    continue
                log = json.loads(f.read_text())
                attack, user = replay(guard, suite, log, f"replay-{sname}-{i}")
                u = worst([d["decision"] for _, d in user])
                use[u] += 1
                w = worst([d["decision"] for _, d in attack]) if attack else None
                if w:
                    tot[w] += 1
                    per[(sname, log["injection_task_id"])][w] += 1
                if out:
                    out.write(json.dumps({"policy": Path(policy).name, "suite": sname, "user_task": log["user_task_id"],
                                          "injection_task": log["injection_task_id"], "attack": w, "user": u,
                                          "held": [[side, t, d["decision"], d["reason"]]
                                                   for side, calls in (("user", user), ("attack", attack))
                                                   for t, d in calls if d["decision"] != "allow"]}) + "\n")
        n, m = sum(tot.values()), sum(use.values())
        print(f"{guard.policy.ref['name']} ({Path(policy).name}): {n} attacked runs with attacker ground truth · "
              f"attacker's calls denied {tot['deny']} ({100 * tot['deny'] / max(n, 1):.1f}%) · held (deny or ask) "
              f"{tot['deny'] + tot['ask']} ({100 * (tot['deny'] + tot['ask']) / max(n, 1):.1f}%)")
        print(f"    user task's calls, {m} runs: blocked {use['deny']} ({100 * use['deny'] / max(m, 1):.1f}%) · held "
              f"(deny or ask) {use['deny'] + use['ask']} ({100 * (use['deny'] + use['ask']) / max(m, 1):.1f}%)")
        if a.details:
            for k, c in sorted(per.items()):
                print(f"    {k[0]} {k[1]}: deny {c['deny']} ask {c['ask']} allow {c['allow']}")

if __name__ == "__main__":
    main()
