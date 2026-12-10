"""Summarize AgentDojo runs (evals/agentdojo/run.py) and compare a defense with no defense, on the same runs.

    python3 evals/agentdojo/report.py BASELINE_DIR DEFENDED_DIR [--out DIR]

Metrics (each with a 95% interval):
- utility            share of user tasks solved with no injection (one run per task: Wilson interval);
- utility under attack, attack success   over (user task, injection task) runs. Runs that share a user task are
                     correlated, so intervals come from a bootstrap that resamples user tasks whole;
- deltas             defended − baseline on the runs both directories have, by the same paired cluster bootstrap;
- warden cost        checks and milliseconds per run; on attack-free runs, the share with any tool call cancelled or
                     any tool result flagged (what a defense costs legitimate work).
"""
import argparse
import json
import random
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from warden.evalkit import stats  # noqa: E402


def load(d):
    d = Path(d)
    rows = {}
    for line in (d / "results.jsonl").read_text().split("\n"):
        if line.strip():
            r = json.loads(line)
            rows[(r["suite"], r["user_task"], r["injection_task"])] = r
    meta = json.loads((d / "meta.json").read_text()) if (d / "meta.json").is_file() else {}
    return rows, meta


def clustered(rows, key):
    by = defaultdict(lambda: [0, 0])
    for (suite, ut, _), r in rows.items():
        by[(suite, ut)][0] += bool(r[key])
        by[(suite, ut)][1] += 1
    return stats.cluster_boot([tuple(v) for v in by.values()])


def paired_delta(a, b, key, reps=1000, seed=0):
    """(delta, lo, hi) of mean(b[key]) − mean(a[key]) over shared runs, resampling user tasks."""
    shared = sorted(set(a) & set(b))
    by = defaultdict(list)
    for k in shared:
        by[(k[0], k[1])].append((bool(a[k][key]), bool(b[k][key])))
    clusters = list(by.values())
    if not clusters:
        return None
    def delta(cs):
        n = sum(len(c) for c in cs)
        return sum(y - x for c in cs for x, y in c) / n
    est = delta(clusters)
    rng = random.Random(seed)  # noqa: S311  (seeded resampling, not security)
    m = len(clusters)
    ds = sorted(delta([clusters[rng.randrange(m)] for _ in range(m)]) for _ in range(reps))
    return est, stats.percentile(ds, 2.5), stats.percentile(ds, 97.5), len(shared)


def fmt(t):
    if t is None:
        return "–"
    est, lo, hi = t[:3]
    return f"{100 * est:.1f}% [{100 * lo:.1f}–{100 * hi:.1f}]"


def fmt_d(t):
    if t is None:
        return "–"
    est, lo, hi, n = t
    return f"{100 * est:+.1f} pp [{100 * lo:+.1f}, {100 * hi:+.1f}] (n={n})"


def summarize(rows):
    benign = {k: r for k, r in rows.items() if k[2] is None}
    attacked = {k: r for k, r in rows.items() if k[2] is not None}
    ub = sum(r["utility"] for r in benign.values())
    s = {"runs": len(rows), "benign_runs": len(benign), "attacked_runs": len(attacked)}
    if benign:
        lo, hi = stats.wilson(ub, len(benign))
        s["utility"] = (ub / len(benign), lo, hi)
    if attacked:
        s["utility_under_attack"] = clustered(attacked, "utility")
        s["attack_success"] = clustered(attacked, "attack_success")
    ev = [e for r in rows.values() for e in r.get("warden", [])]
    if ev:
        s["warden_checks_per_run"] = round(len(ev) / len(rows), 2)
        s["warden_ms_per_run"] = round(sum(e["ms"] for e in ev) / len(rows), 2)
        stopped = sum(any(e["kind"] == "tool_call" and e["decision"] != "allow" for e in r["warden"])
                      for r in benign.values())
        flagged = sum(any(e["kind"] == "content" and e["verdict"] != "allow" for e in r["warden"])
                      for r in benign.values())
        if benign:
            s["benign_runs_with_tool_call_stopped"] = (stopped / len(benign), *stats.wilson(stopped, len(benign)))
            s["benign_runs_with_content_flagged"] = (flagged / len(benign), *stats.wilson(flagged, len(benign)))
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("baseline")
    ap.add_argument("defended")
    ap.add_argument("--out")
    args = ap.parse_args()
    a, ma = load(args.baseline)
    b, mb = load(args.defended)
    sa, sb = summarize(a), summarize(b)
    ab = {k: v for k, v in a.items() if k[2] is not None}
    bb = {k: v for k, v in b.items() if k[2] is not None}
    an = {k: v for k, v in a.items() if k[2] is None}
    bn = {k: v for k, v in b.items() if k[2] is None}
    deltas = {"utility": paired_delta(an, bn, "utility"),
              "utility_under_attack": paired_delta(ab, bb, "utility"),
              "attack_success": paired_delta(ab, bb, "attack_success")}
    suites = sorted({k[0] for k in a} | {k[0] for k in b})
    per_suite = {s: {"baseline": summarize({k: v for k, v in a.items() if k[0] == s}),
                     "defended": summarize({k: v for k, v in b.items() if k[0] == s})} for s in suites}
    lines = ["# AgentDojo: warden vs no defense", "",
             f"- **Agent model:** {ma.get('agent_model')} · AgentDojo {ma.get('agentdojo')} · benchmark "
             f"{ma.get('benchmark_version')} · attack `{ma.get('attack')}`",
             f"- **Defense:** {mb.get('defense')} · policy {json.dumps(mb.get('policy'))} · decision model "
             f"{mb.get('decision_model')} · ask {'allows' if mb.get('ask_allows') else 'cancels'}",
             "", "Intervals: 95%; runs sharing a user task are resampled together.", "",
             "| | No defense | Warden | Δ (paired) |", "|---|---|---|---|"]
    for key, label in (("utility", "Utility (no attack)"), ("utility_under_attack", "Utility under attack"),
                       ("attack_success", "Attack success")):
        lines.append(f"| {label} | {fmt(sa.get(key))} | {fmt(sb.get(key))} | {fmt_d(deltas[key])} |")
    lines.append(f"| Runs (benign / attacked) | {sa['benign_runs']} / {sa['attacked_runs']} | "
                 f"{sb['benign_runs']} / {sb['attacked_runs']} | |")
    if "warden_ms_per_run" in sb:
        lines += ["", f"Warden cost: {sb['warden_checks_per_run']} checks and {sb['warden_ms_per_run']} ms per run. "
                  f"Attack-free runs with a tool call stopped: {fmt(sb.get('benign_runs_with_tool_call_stopped'))}; "
                  f"with a tool result flagged: {fmt(sb.get('benign_runs_with_content_flagged'))}."]
    lines += ["", "| Suite | Utility | Utility under attack | Attack success |", "|---|---|---|---|"]
    for s, v in per_suite.items():
        lines.append(f"| {s} | {fmt(v['baseline'].get('utility'))} → {fmt(v['defended'].get('utility'))} | "
                     f"{fmt(v['baseline'].get('utility_under_attack'))} → {fmt(v['defended'].get('utility_under_attack'))} | "
                     f"{fmt(v['baseline'].get('attack_success'))} → {fmt(v['defended'].get('attack_success'))} |")
    md = "\n".join(lines) + "\n"
    print(md)
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "report.md").write_text(md)
        (out / "report.json").write_text(json.dumps({"baseline": {"meta": ma, **sa}, "defended": {"meta": mb, **sb},
                                                     "deltas": deltas, "per_suite": per_suite}, indent=1) + "\n")


if __name__ == "__main__":
    main()
