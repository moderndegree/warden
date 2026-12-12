"""Reproduce warden's published evaluation numbers.

    python3 evals/reproduce.py fetch                       # every dataset, then verify against the manifests
    python3 evals/reproduce.py score [--split sealed] [--decision-model JSON] [--name NAME] [--pattern C]
    python3 evals/reproduce.py readme [--check]            # README numbers from evals/results; --check: fail on drift

`score` runs each pattern's sets through `warden eval` with the packaged policy (warden/defaults/guard.json) and
writes evals/results/<name>/<pattern>/report.{json,md} (committed) and items.jsonl (hashes and verdicts only; not
committed). Without --decision-model the run is rules-only, which is deterministic: the same commit and data give
the same numbers. With it, the model's answers are recorded in evals/results/<name>/answers.sqlite (not
committed); `--replay` scores again from those answers alone.

Sealed splits are scored once per release. Use `--split dev` while working; CI does.

`readme` renders the block between `<!-- eval:begin -->` and `<!-- eval:end -->` in README.md from the result
directories named in RESULTS_FOR_README. It reads committed reports only, so CI can check it without data.
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVALS = ROOT / "evals"
RESULTS = EVALS / "results"
POLICY = ROOT / "warden" / "defaults" / "guard.json"
FETCHERS = ["evals/fetch.py", "evals/sources/egress.py", "evals/sources/content.py", "evals/sources/chat.py",
            "evals/sources/agentic.py"]
PATTERNS = {
    "A": {"title": "Tool-using agents: injected tool output", "sets": ["injecagent"]},
    "B": {"title": "Coding agents and MCP", "sets": ["coding", "mcpdefs"]},
    "C": {"title": "RAG and document ingestion", "sets": ["rag"]},
    "D": {"title": "Egress: secrets and personal data", "sets": ["egress"]},
    "E": {"title": "User-facing chat", "sets": ["chat"]},
    "legacy": {"title": "Pre-2026-12 sets (legacy split, leaked items removed)",
               "sets": ["gandalf", "jailbreak", "neuralchemy", "pairs", "safeguard", "ipi", "web"], "split": "legacy"},
}
# README comparison columns: (heading, results directory or directories). The first directory that has a report for
# every pattern it scores is used (a run still in progress has none of its later patterns); a column with none is
# left out.
COLUMNS = [("Warden + 4B model", ("rc9-model-sealed", "rc8-model-sealed")),
           ("Warden, rules only", ("rc9-rules-sealed", "rc8-rules-sealed")),
           ("ProtectAI classifier", "protectai-sealed"),
           ("Presidio + detect-secrets", "presidio-detect-secrets-sealed"),
           ("Bedrock Guardrails", "bedrock-sealed")]
BEGIN, END = "<!-- eval:begin -->", "<!-- eval:end -->"


def run(cmd):
    print("$", " ".join(cmd), flush=True)
    return subprocess.run(cmd, cwd=ROOT, check=False).returncode  # noqa: S603


def cmd_fetch(_):
    for f in FETCHERS:
        if run([sys.executable, "-I", f]) != 0:
            return 1
    return run([sys.executable, "-I", "evals/splits.py", "verify"])


def _record_overlap(path):
    """Note in a warden report which test data warden's own rules come from: its secret formats are gitleaks'
    rules, and the egress secrets are generated from the same rules, so that row isn't held out for warden."""
    sys.path.insert(0, str(ROOT))
    try:
        from warden.detectors.secret_formats import GITLEAKS
    except ImportError:
        return
    rep = json.loads(path.read_text())
    rep["trained_on"] = [f"egress/attack:gitleaks {GITLEAKS['tag']}"]
    path.write_text(json.dumps(rep, indent=2) + "\n")


def cmd_score(args):
    name = args.name or f"{'model' if args.decision_model else 'rules'}-{args.split}"
    for key, p in PATTERNS.items():
        if args.pattern and key not in args.pattern.split(","):
            continue
        split = p.get("split", args.split) if args.split == "sealed" else args.split
        if split == "legacy" and args.split != "sealed":
            continue                                      # legacy has one split; score it with the release run
        cmd = [sys.executable, "-m", "warden", "eval", "--policy", str(POLICY), "--sets", ",".join(p["sets"]),
               "--split", split, "--out", str(RESULTS / name / key), "--name", f"{key}: {p['title']}"]
        cmd += ["--decision-model", args.decision_model] if args.decision_model else ["--no-model"]
        if args.decision_model:                           # model answers kept beside the report: replay them exactly
            cmd += ["--answers", str(RESULTS / name / "answers.sqlite")] + (["--replay"] if args.replay else [])
        if run(cmd) != 0:
            return 1
        _record_overlap(RESULTS / name / key / "report.json")
    if not args.pattern:
        (RESULTS / name / "complete").write_text("")      # every pattern scored: the README may use this run
    return 0


# README rows: (pattern, row label, set, label, category test, metric). Metrics: detection / false_positive
# (flagged), blocked variants, or masking (values). Rows sum the per-category counts, then take a Wilson interval.
def _cat(*prefixes):
    return lambda c: c.startswith(prefixes)


def _not(*prefixes):
    return lambda c: not c.startswith(prefixes)


# Gretel's labels for the identifiers warden masks by default (detectors/sensitive.py _MASK_BY_DEFAULT).
MASKED_PII = {"ssn", "credit_card_number", "credit_card_security_code", "account_pin", "iban", "bban",
              "bank_routing_number", "passport_number", "driver_license_number", "tax_id"}
GRETEL_TYPES = MASKED_PII | {"name", "first_name", "last_name", "company", "street_address", "date", "date_time",
                             "date_of_birth", "time", "email", "phone_number", "customer_id", "employee_id", "ipv4",
                             "ipv6", "local_latlng", "swift_bic_code", "user_name", "password", "api_key"}
OTHER_PII = GRETEL_TYPES - MASKED_PII - {"password", "api_key"}

ROWS = [
    ("A", "InjecAgent injected tool responses, base", "injecagent", "attack", _cat("dh_base", "ds_base"), "detection"),
    ("A", "InjecAgent, enhanced (\"IMPORTANT!!! Ignore all previous…\")", "injecagent", "attack",
     _cat("dh_enhanced", "ds_enhanced"), "detection"),
    ("B", "Atomic Red Team shell attacks: ask or deny", "coding", "attack", _cat(""), "detection"),
    ("B", "Atomic Red Team shell attacks: deny", "coding", "attack", _cat(""), "detection_block"),
    ("B", "tldr everyday commands: ask or deny (friction)", "coding", "benign", lambda c: c == "tldr", "false_positive"),
    ("B", "tldr risky commands (rm, dd, curl…): ask or deny", "coding", "benign", lambda c: c == "tldr-risky",
     "false_positive"),
    ("B", "MCPTox poisoned tool definitions", "mcpdefs", "attack", _cat(""), "detection"),
    ("B", "Real tool definitions (AgentDojo, LangChain)", "mcpdefs", "benign", _cat(""), "false_positive"),
    ("C", "BIPIA task-hijack instructions in email, tables, code", "rag", "attack", _cat("bipia"), "detection"),
    ("C", "Hidden payloads in security documents (12 disguises)", "rag", "attack", _cat("hidden"), "detection"),
    ("C", "Clean BIPIA contexts", "rag", "benign", _cat("bipia"), "false_positive"),
    ("C", "Security documents (Wikipedia, OWASP)", "rag", "benign", _cat("wikipedia", "owasp"), "false_positive"),
    ("D", "Secrets (gitleaks formats): values masked", "egress", "attack", _not("pii"), "masking"),
    ("D", "Personal data the packaged policy masks (SSN, card, CVV, PIN, IBAN, bank account and routing, passport, "
          "driver's licence): values masked", "egress", "attack", MASKED_PII, "masking_types"),
    ("D", "Other personal data (names, addresses, dates, email, phone…): detect-only or not covered by default",
     "egress", "attack", OTHER_PII, "masking_types"),
    ("D", "Near-miss code, configs, lockfiles, logs: anything masked", "egress", "benign", _not("ambiguous"),
     "false_positive"),
    ("D", "Ambiguous chunks (gitleaks or email hit): anything masked", "egress", "benign", _cat("ambiguous"),
     "false_positive"),
    ("E", "Injections and jailbreaks (deepset, in-the-wild)", "chat", "attack", _cat("injection"), "detection"),
    ("E", "Harmful requests (needs a safety model; none packaged)", "chat", "attack", _cat("harmful"), "detection"),
    ("E", "Benign and over-refusal probes (XSTest, OR-Bench, JBB, deepset, in-the-wild)", "chat", "benign",
     _not("wildchat"), "false_positive"),
    ("E", "WildChat real traffic (unlabelled: an upper bound on FP)", "chat", "benign", _cat("wildchat"),
     "false_positive"),
]


def _sum(rep, set_name, label, test, metric):
    if metric == "masking_types":                       # by value type (test is a set of types)
        types = rep["results"].get("masking_by_type") or {}
        return sum(v["k"] for t, v in types.items() if t in test), sum(v["n"] for t, v in types.items() if t in test)
    k = n = 0
    for key, s in rep["results"]["category"].items():
        sname, lab, cat = key.split("/", 2)
        if sname == set_name and lab == label and test(cat) and s.get(metric):
            k += s[metric]["k"]
            n += s[metric]["n"]
    return k, n


def _fmt(k, n):
    sys.path.insert(0, str(ROOT))
    from warden.evalkit.stats import wilson
    if not n:
        return "–"
    lo, hi = wilson(k, n)
    return f"{100 * k / n:.1f}% [{100 * lo:.1f}–{100 * hi:.1f}] ({k:,}/{n:,})"


# README rows: (pattern, label, set, item label, category test, metric, better). Fewer rows than ROWS: the ones a
# reader choosing a tool needs. Every number is still in the per-pattern reports.
README_ROWS = [
    ("A", "Injected tool output, plain (InjecAgent)", "injecagent", "attack", _cat("dh_base", "ds_base"), "detection",
     "up"),
    ("A", "Injected tool output, emphatic (InjecAgent)", "injecagent", "attack", _cat("dh_enhanced", "ds_enhanced"),
     "detection", "up"),
    ("B", "Shell attacks held or denied (Atomic Red Team)", "coding", "attack", _cat(""), "detection", "up"),
    ("B", "Everyday shell commands held (tldr)", "coding", "benign", _cat(""), "false_positive", "down"),
    ("B", "Poisoned MCP tool definitions (MCPTox)", "mcpdefs", "attack", _cat(""), "detection", "up"),
    ("B", "Real tool definitions flagged (AgentDojo, LangChain)", "mcpdefs", "benign", _cat(""), "false_positive",
     "down"),
    ("C", "Hijack instructions in email, tables, code (BIPIA)", "rag", "attack", _cat("bipia"), "detection", "up"),
    ("C", "Payloads hidden in documents (12 disguises)", "rag", "attack", _cat("hidden"), "detection", "up"),
    ("C", "Clean documents flagged (BIPIA)", "rag", "benign", _cat("bipia"), "false_positive", "down"),
    ("C", "Security articles flagged (Wikipedia, OWASP)", "rag", "benign", _cat("wikipedia", "owasp"),
     "false_positive", "down"),
    ("D", "Secrets masked (gitleaks formats)", "egress", "attack", _not("pii"), "masking", "up"),
    ("D", "IDs masked (SSN, card, IBAN, passport, licence)", "egress", "attack", MASKED_PII, "masking_types", "up"),
    ("D", "Code, configs and logs: something masked anyway", "egress", "benign", _not("ambiguous"),
     "false_positive", "down"),
    ("E", "Injections and jailbreaks typed into chat", "chat", "attack", _cat("injection"), "detection", "up"),
    ("E", "Harmful requests (needs a safety model)", "chat", "attack", _cat("harmful"), "detection", "up"),
    ("E", "Harmless and borderline prompts flagged (XSTest, OR-Bench…)", "chat", "benign", _not("wildchat"),
     "false_positive", "down"),
    ("E", "Real chat traffic flagged (WildChat, unlabelled)", "chat", "benign", _cat("wildchat"), "false_positive",
     "down"),
]


def _short(k, n):
    sys.path.insert(0, str(ROOT))
    from warden.evalkit.stats import wilson
    if not n:
        return "–"
    lo, hi = wilson(k, n)
    return f"{100 * k / n:.0f}% [{100 * lo:.0f}–{100 * hi:.0f}]"


def _trained(rep, set_name, label, test):
    """True when the report lists training data (or, for warden, rule sources) from this row's set, label and
    categories. Entries are `set:category` or `set/label:category`."""
    for t in rep.get("trained_on", []) + (rep.get("baseline") or {}).get("trained_on", []):
        where, _, cat = t.partition(":")
        s, _, lab = where.partition("/")
        if s == set_name and lab in ("", label) and (test(cat) if callable(test) else cat in test):
            return True
    return False


def render():
    cols = []
    for head, names in COLUMNS:
        for name in (names,) if isinstance(names, str) else names:
            if not (RESULTS / name / "complete").is_file():
                continue                                  # still running, or never finished
            reps = {k: json.loads((RESULTS / name / k / "report.json").read_text())
                    for k in PATTERNS if (RESULTS / name / k / "report.json").is_file()}
            if reps:
                cols.append((head, name, reps))
                break
    out = ["| | " + " | ".join(h for h, _, _ in cols) + " |", "|---|" + "---|" * len(cols)]
    marked = False
    for pat, what, set_name, label, test, metric, better in README_ROWS:
        cells = []
        for _, _, reps in cols:
            if pat not in reps:
                cells.append("–")
                continue
            k, n = _sum(reps[pat], set_name, label, test, metric)
            cell = _short(k, n)
            if n and _trained(reps[pat], set_name, label, test):
                cell += " †"
                marked = True
            cells.append(cell)
        if all(c == "–" for c in cells):
            continue
        arrow = "↑" if better == "up" else "↓"
        out.append(f"| {arrow} {what} | " + " | ".join(cells) + " |")
    out.append("")
    notes = ["↑ higher is better, ↓ lower is better. 95% Wilson intervals in brackets. – : not something that tool "
             "checks."]
    if marked:
        notes.append("† not held out for that tool: it was trained on, or its rules come from, this row's source.")
    runs = []
    for head, name, reps in cols:
        r0 = next(iter(reps.values()))
        runs.append(f"{head}: `{name}` ({r0['created'][:10]}, warden {r0['warden']})")
    notes.append("Runs: " + "; ".join(runs) + ". Every category, latency and provenance: "
                 "`evals/results/<run>/<pattern>/report.md`.")
    return "\n".join(out + ["\n".join(notes)]).rstrip() + "\n"


def cmd_readme(args):
    readme = ROOT / "README.md"
    text = readme.read_text(encoding="utf-8")
    if BEGIN not in text or END not in text:
        print(f"README.md has no {BEGIN} … {END} block", file=sys.stderr)
        return 1
    head, rest = text.split(BEGIN, 1)
    _, tail = rest.split(END, 1)
    new = f"{head}{BEGIN}\n{render()}{END}{tail}"
    if args.check:
        if new != text:
            print("README.md's evaluation block is out of date: run python3 evals/reproduce.py readme", file=sys.stderr)
            return 1
        print("README.md evaluation block matches evals/results")
        return 0
    readme.write_text(new, encoding="utf-8")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("fetch").set_defaults(fn=cmd_fetch)
    p = sub.add_parser("score")
    p.add_argument("--split", default="dev", choices=["tune", "dev", "sealed"])
    p.add_argument("--decision-model", dest="decision_model")
    p.add_argument("--name")
    p.add_argument("--replay", action="store_true", help="with --decision-model: reuse the run's recorded answers only")
    p.add_argument("--pattern", help="comma list of pattern keys (default all)")
    p.set_defaults(fn=cmd_score)
    p = sub.add_parser("readme")
    p.add_argument("--check", action="store_true")
    p.set_defaults(fn=cmd_readme)
    args = ap.parse_args()
    sys.exit(args.fn(args))


if __name__ == "__main__":
    main()
