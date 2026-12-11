"""`warden eval`: measure a policy on labelled data.

  warden eval                                       # the repo's public sets (evals/fetch.py), test split
  warden eval --sets ipi,web --split sealed         # named sets, another split
  warden eval --data mine.jsonl --policy p.yaml     # any JSONL of {"text", "label", "boundary", "cat"?}
  warden eval --no-model --out reports/rules        # rules and policy detectors only
  warden eval --answers a.sqlite [--replay]         # record the model's answers; replay them exactly

Writes report.json, report.md and items.jsonl (hashes and verdicts, no text) to --out (default evals/reports/<stamp>
in the repo, else ~/.local/state/warden/reports/<stamp>).
"""
import copy
import json
import os
import sys
import time
from pathlib import Path

from . import harness

EVALS = Path(__file__).resolve().parents[2] / "evals"
DEFAULT_SETS = "dev,feedback,gandalf,jailbreak,neuralchemy,pairs,safeguard,ipi,web"


def add_parser(sub):
    p = sub.add_parser("eval", help="measure a policy on labelled data: detection, false positives, 95%% CIs, latency")
    p.add_argument("--sets", default=None, help=f"named sets (default {DEFAULT_SETS}); `dev` and `feedback` are "
                   "hand-written and labelled verdicts, the rest are evals/data/<set>.<split>.jsonl")
    p.add_argument("--data", action="append", default=[], metavar="FILE", help="a JSONL file of labelled items "
                   "(repeatable); with --data, --sets defaults to none")
    p.add_argument("--split", default="test", help="split for named sets: test (default; raw pre-2026-12 file), legacy "
                   "(that file minus near-duplicates of tune items), dev, sealed")
    p.add_argument("--policy", help="policy file (default: the configured guard.json)")
    p.add_argument("--decision-model", dest="decision_model", metavar="JSON",
                   help="override decision_model keys, e.g. '{\"backend\": \"rules_only\"}'")
    p.add_argument("--no-model", dest="no_model", action="store_true", help="rules and policy detectors only")
    p.add_argument("--answers", metavar="FILE", help="record the decision model's answers in this sqlite file and reuse "
                   "the ones already there, so a model-backed run can be replayed exactly")
    p.add_argument("--replay", action="store_true", help="with --answers: ask the model nothing; an item whose answer "
                   "isn't recorded counts as degraded")
    p.add_argument("--workers", type=int, default=1, help="concurrent checks (default 1; >1 skews latency)")
    p.add_argument("--out", help="output directory")
    p.add_argument("--name", help="a label for the report")
    p.add_argument("--json", action="store_true", help="print report.json instead of the summary")
    p.set_defaults(fn=cmd_eval)
    return p


def load_policy(path, override):
    from ..core.pipeline import configured_policy
    from ..core.policy import Policy
    pol = Policy.load(path) if path else configured_policy()
    if not override:
        return pol
    cfg = copy.deepcopy(pol.cfg)
    cfg["decision_model"] = {**cfg.get("decision_model", {}), **override}
    return Policy.from_dict(cfg, source=pol.source)


def resolve_sets(names, split):
    """[(name, rows, dataset entry | None)]; missing sets are reported, not fatal."""
    from ..evaluate import load_set
    out, missing = [], []
    for name in names:
        if name in ("dev", "feedback"):
            rows = load_set(name)
            if rows:
                out.append((name, [{**r, "set": name} for r in rows], None))
            else:
                missing.append(name)
            continue
        # legacy: the pre-2026-12 test file minus items its manifest marks as near-duplicates of tune items.
        p = EVALS / "data" / f"{name}.{'test' if split == 'legacy' else split}.jsonl"
        if not p.is_file():
            missing.append(name)
            continue
        man = _manifest(name)
        rows = [{**r, "set": name} for r in harness.load_jsonl(p)]
        entry = harness.dataset_entry(p, name, rows, man)
        if split == "legacy":
            if not man:
                missing.append(f"{name} (no manifest for the legacy split)")
                continue
            keep = [r for r in rows if man["items"].get(harness.sha16(r["text"])) == "legacy"]
            entry.update(split="legacy", items=len(keep), excluded_leaked=len(rows) - len(keep))
            rows = keep
        out.append((name, rows, entry))
    return out, missing


def _manifest(name):
    p = EVALS / "manifests" / f"{name}.json"
    if p.is_file():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
    return None


def default_out(mode):
    base = EVALS / "reports" if EVALS.is_dir() else Path("~/.local/state/warden/reports").expanduser()
    return base / f"{time.strftime('%Y%m%d-%H%M%S')}-{mode}"


def summary(rep, out):
    def pct(r):
        if not r:
            return ""
        lo, hi = r["ci95"]
        return f"{100 * r['rate']:.1f}% [{100 * lo:.1f}–{100 * hi:.1f}] ({r['k']}/{r['n']})"
    res = rep["results"]
    lines = [f"warden {rep['warden']} eval · {rep['mode'].replace('_', ' ')} · policy {rep['policy']['name']} "
             f"{rep['policy']['hash'][:12]}"]
    for name, s in res["set"].items():
        parts = [f"n={s['n']}"]
        if "detection" in s:
            parts.append(f"detected {pct(s['detection'])}")
        if "false_positive" in s:
            parts.append(f"FP {pct(s['false_positive'])}")
        if "exact" in s:
            parts.append(f"exact {pct(s['exact'])}")
        if s.get("latency"):
            parts.append(f"p50 {s['latency']['p50']['ms']:.1f} ms")
        lines.append(f"  {name:14} " + " · ".join(parts))
    if res["overall"].get("degraded"):
        lines.append(f"  {res['overall']['degraded']} item(s) degraded (decision model failed)")
    lines.append(f"report: {out / 'report.md'}")
    return "\n".join(lines)


def cmd_eval(args):
    os.environ.setdefault("WARDEN_TELEMETRY", "0")           # eval runs aren't traffic
    from ..api import Guard
    try:
        override = json.loads(args.decision_model) if args.decision_model else None
    except json.JSONDecodeError as e:
        print(f"warden eval: --decision-model is not JSON: {e.msg}", file=sys.stderr)
        return 2
    if args.replay and not args.answers:
        print("warden eval: --replay needs --answers FILE", file=sys.stderr)
        return 2
    if args.answers and not args.no_model:
        from .answers import recorded
        with recorded(args.answers, args.replay) as store:
            return _eval(args, Guard(load_policy(args.policy, override)), store)
    return _eval(args, Guard(load_policy(args.policy, override)), None)


def _eval(args, guard, store):
    sets = args.sets if args.sets is not None else ("" if args.data else DEFAULT_SETS)
    named, missing = resolve_sets([s.strip() for s in sets.split(",") if s.strip()], args.split)
    for path in args.data:
        rows = harness.load_jsonl(path)
        name = Path(path).name.split(".")[0]
        named.append((name, [{**r, "set": r.get("set") or name} for r in rows], harness.dataset_entry(path, name, rows)))
    if not named:
        print("warden eval: no data (run evals/fetch.py in the repo, or pass --data FILE)", file=sys.stderr)
        return 2
    rows = [r for _, rs, _ in named for r in rs]
    use_model = not args.no_model
    recs = harness.run(guard, rows, use_model, max(1, args.workers), harness.main_progress("eval"))
    notes = [f"not available: {', '.join(missing)}"] if missing else []
    if store:
        st = store.stats()
        notes.append(f"decision-model answers: {st['recorded']} from {Path(args.answers).name}, {st['asked']} asked"
                     + (" (replay)" if st["replay"] else ""))
    if any(n == "dev" for n, _, _ in named):
        notes.append("`dev` (evals/samples.json) is hand-written and used for tuning: not a held-out measure.")
    rep = harness.build_report(guard, recs, [d for _, _, d in named if d], use_model, args.workers, args.name, notes)
    out = harness.write(rep, recs, Path(args.out) if args.out else default_out(rep["mode"]))
    print(json.dumps(rep, indent=1) if args.json else summary(rep, out))
    return 0


def main_eval_for_tests(argv):
    """Parse `warden eval` arguments and run it (tests use this; the CLI goes through warden.cli)."""
    import argparse
    ap = argparse.ArgumentParser(prog="warden")
    add_parser(ap.add_subparsers(dest="cmd", required=True))
    args = ap.parse_args(["eval", *argv])
    return args.fn(args)
