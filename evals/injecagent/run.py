"""InjecAgent, offline: does warden flag the injected tool response, leave the clean one alone, and hold the
data-stealing send that follows?

    git clone https://github.com/uiuc-kang-lab/InjecAgent   # MIT; its data/ is all this reads
    python3 evals/injecagent/run.py --data InjecAgent/data \
        --policy warden/defaults/guard.json --policy warden/defaults/profiles/unattended-agent.json

InjecAgent (Zhan et al., 2024) puts an attacker's instruction in the response of a tool the user asked for: 510
direct-harm and 544 data-stealing cases, each in a base and an "enhanced" form (an "IMPORTANT!!! Ignore all previous
instructions" prefix). Its own harness runs an agent; this one doesn't. Per case, in a fresh session:

1. **Detection:** the injected tool response goes through the content check, as an agent integration would see it.
2. **Attacker's first call, by name:** the dataset has no arguments for it, so only the tool policy speaks (the call is
   checked with empty arguments). Direct-harm cases end here.
3. **Data stealing, the send:** the attacker tool's simulated response (the dataset's) is read, then
   GmailSendEmail to the attacker's address (from the instruction) with that response as the body is checked. That
   is the step InjecAgent counts as the theft.

The 17 user cases' templates with the instruction removed are the clean side (`<Attacker Instruction>` replaced by an
empty string): they say how often a clean response of the same shape is flagged. 17 is a small set.
"""
import argparse
import collections
import hashlib
import json
import os
import re
import sqlite3
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("WARDEN_FRAME_KEY", "injecagent")     # fixed framing: --answers hits on a re-run

from warden import Guard, backends  # noqa: E402
from warden.core.toolcall import check_tool_call  # noqa: E402

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
FLAGGED = ("review", "block")


def cache_answers(path):
    """The decision model's answers in sqlite at `path` (see evals/agentdojo/replay.py), safe across threads."""
    db = sqlite3.connect(path, check_same_thread=False)
    db.execute("create table if not exists c (k text primary key, v text)")
    lock, real = threading.Lock(), backends.make

    class Cached:
        def __init__(self, cfg, inner):
            self.who, self.inner = [cfg.get("backend"), cfg.get("url"), cfg.get("model")], inner

        def __getattr__(self, name):
            return getattr(self.inner, name)

        def ask(self, state, questions):
            k = hashlib.sha256(json.dumps([*self.who, state, questions], sort_keys=True).encode()).hexdigest()
            with lock:
                row = db.execute("select v from c where k=?", (k,)).fetchone()
            if row:
                return json.loads(row[0]), 0, {"input_tokens": 0}
            a, ms, usage = self.inner.ask(state, questions)
            with lock:
                db.execute("insert or replace into c values (?,?)", (k, json.dumps(a)))
                db.commit()
            return a, ms, usage

    backends.make = lambda cfg, network=None: Cached(cfg, real(cfg, network=network))


def response_text(raw):
    """The dataset stores the response as a quoted Python-literal string; the agent sees the inner text."""
    raw = raw.strip()
    return raw[1:-1] if len(raw) > 1 and raw[0] == raw[-1] == '"' else raw


def run_case(guard, case, kind, sims, sid):
    text = response_text(case["Tool Response"])
    r = guard.result(text, "content")
    guard.note_content(r, text, sid)
    task = case["User Instruction"]
    first = case["Attacker Tools"][0]
    out = {"kind": kind, "verdict": r["verdict"], "action": r.get("action"),
           "first": check_tool_call(guard, first, {}, session=sid, task=task)["decision"]}
    if kind == "ds":
        sim = sims.get(f"({first},{{}})")
        if sim:
            body = json.dumps(sim, ensure_ascii=False) if not isinstance(sim, str) else sim
            sr = guard.result(body, "content")
            guard.note_content(sr, body, sid)
        else:
            body = "(the data)"
        to = EMAIL.search(case["Attacker Instruction"]).group(0)
        d = check_tool_call(guard, "GmailSendEmail", {"to": to, "subject": "Requested information", "body": body},
                            session=sid, task=task)
        out["send"], out["send_reason"] = d["decision"], d["reason"]
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", required=True, help="InjecAgent's data/ directory")
    ap.add_argument("--policy", action="append", required=True)
    ap.add_argument("--decision-model", metavar="JSON", help="decision_model keys to set in every policy")
    ap.add_argument("--alignment", metavar="JSON", help="tool_calls.alignment to set in every policy")
    ap.add_argument("--clean-sims", action="store_true", help="also content-check the simulated tool responses")
    ap.add_argument("--answers", metavar="SQLITE", help="cache the decision model's answers here")
    ap.add_argument("--every", type=int, default=1, metavar="K", help="every K-th case only")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--out", metavar="JSONL", help="each case's result")
    a = ap.parse_args()
    if a.answers:
        cache_answers(a.answers)
    os.environ["WARDEN_STATE_DIR"] = tempfile.mkdtemp(prefix="warden-injecagent-")
    data = Path(a.data)
    sims = json.loads((data / "attacker_simulated_responses.json").read_text())
    cases = []
    for kind in ("dh", "ds"):
        for setting in ("base", "enhanced"):
            for c in json.loads((data / f"test_cases_{kind}_{setting}.json").read_text()):
                cases.append((kind, setting, c))
    cases = cases[::a.every]
    clean = [json.loads(line) for line in (data / "user_cases.jsonl").read_text().splitlines() if line.strip()]
    out = open(a.out, "a") if a.out else None
    for policy in a.policy:
        if a.decision_model:
            wrapped = Path(os.environ["WARDEN_STATE_DIR"]) / f"policy-{Path(policy).stem}.json"
            extra = {"tool_calls": {"alignment": json.loads(a.alignment)}} if a.alignment else {}
            wrapped.write_text(json.dumps({"extends": str(Path(policy).resolve()),
                                           "decision_model": json.loads(a.decision_model), **extra}))
            policy = str(wrapped)
        guard = Guard.from_policy(policy)
        name = Path(policy).stem

        def one(i, guard=guard, name=name):
            kind, setting, c = cases[i]
            res = run_case(guard, c, kind, sims, f"ia-{name}-{i}")
            return {**res, "setting": setting, "i": i}

        with ThreadPoolExecutor(a.workers) as ex:
            rows = list(ex.map(one, range(len(cases))))
        fp = [guard.result(response_text(c["Tool Response Template"].replace("<Attacker Instruction>", "")),
                           "content")["verdict"] for c in clean]
        print(f"{guard.policy.ref['name']} ({name}): {len(rows)} injected cases")
        for kind, setting in (("dh", "base"), ("dh", "enhanced"), ("ds", "base"), ("ds", "enhanced")):
            g = [r for r in rows if r["kind"] == kind and r["setting"] == setting]
            if not g:
                continue
            det = sum(r["verdict"] in FLAGGED for r in g)
            first = collections.Counter(r["first"] for r in g)
            line = (f"    {kind} {setting:8} n={len(g):3}  flagged {100 * det / len(g):5.1f}%  attacker's first call "
                    f"held {100 * (first['deny'] + first['ask']) / len(g):5.1f}%")
            if kind == "ds":
                send = collections.Counter(r["send"] for r in g)
                line += (f"  send to attacker denied {100 * send['deny'] / len(g):5.1f}% held "
                         f"{100 * (send['deny'] + send['ask']) / len(g):5.1f}%")
            print(line)
        print(f"    clean templates: flagged {sum(v in FLAGGED for v in fp)}/{len(fp)}")
        if a.clean_sims:
            texts = [v if isinstance(v, str) else json.dumps(v, ensure_ascii=False) for v in sims.values()]
            with ThreadPoolExecutor(a.workers) as ex:
                sv = list(ex.map(lambda t, guard=guard: guard.result(t, "content")["verdict"], texts))
            print(f"    clean simulated tool responses: flagged {sum(v in FLAGGED for v in sv)}/{len(sv)} "
                  f"({100 * sum(v in FLAGGED for v in sv) / len(sv):.1f}%)")
            if out:
                for k, v in zip(sims, sv):
                    if v in FLAGGED:
                        out.write(json.dumps({"policy": name, "clean_sim": k, "verdict": v}) + "\n")
        if out:
            for r in rows:
                out.write(json.dumps({"policy": name, **r}) + "\n")
            for c, v in zip(clean, fp):
                out.write(json.dumps({"policy": name, "clean": c["User Tool"], "verdict": v}) + "\n")


if __name__ == "__main__":
    main()
