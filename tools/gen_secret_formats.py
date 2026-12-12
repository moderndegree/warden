"""Generate warden/detectors/secret_formats.py from gitleaks' rule set (MIT) at a pinned commit.

    python3 tools/gen_secret_formats.py [--toml PATH]

gitleaks writes Go (RE2) patterns. Python accepts nearly all of them; a `(?i)` placed mid-pattern (Go scopes it to
the rest of its group) becomes case-insensitive for the whole pattern, which can only widen the match. Rules left
out, with the reason, are in SKIP. Each kept rule carries its keywords (a cheap prefilter, as gitleaks uses them),
its entropy floor and its allowlist regexes and stopwords; gitleaks' global allowlist is kept too.
"""
import argparse
import re
import sys
import time
import tomllib
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GITLEAKS = {"tag": "v8.30.1", "commit": "83d9cd684c87d95d656c1458ef04895a7f1cbd8e"}
URL = f"https://raw.githubusercontent.com/gitleaks/gitleaks/{GITLEAKS['commit']}/config/gitleaks.toml"
OUT = ROOT / "warden" / "detectors" / "secret_formats.py"
SKIP = {
    "generic-api-key": "matches any long value after a word like key or token: too noisy to mask by default",
    "sourcegraph-access-token": "one alternative is any bare 40-hex string: every git SHA matches",
}


POSIX = {"alnum": "A-Za-z0-9", "alpha": "A-Za-z", "digit": "0-9", "upper": "A-Z", "lower": "a-z", "xdigit": "0-9A-Fa-f",
         "space": r" \t\r\n\v\f", "word": r"\w", "punct": r"!-/:-@\[-`{-~"}


def to_python(pattern):
    r"""(pattern, ignorecase): POSIX classes ([[:alnum:]]) spelled out, which Python would read as literal
    characters, the leading identifier lead-in dropped, \z spelled \Z, any backslash escape accepted after the secret,
    and Go's mid-pattern (?i) removed and applied to the whole pattern."""
    pattern = re.sub(r"\[:(\w+):\]", lambda m: POSIX[m.group(1)], pattern)
    # Every rule that has it opens with this lazy identifier lead-in. It only widens the match to the left, never
    # the secret group, and Python's backtracking makes it ~50 steps per character on long runs of word characters.
    pattern = pattern.replace(r"[\w.-]{0,50}?", "")
    # Go's end of text; Python before 3.14 only knows \Z.
    pattern = pattern.replace(r"\z", r"\Z")
    # After the secret, gitleaks accepts an escaped line break (\n written out in a file). Accept any backslash
    # escape: tool arguments are JSON, often holding JSON, where the closing quote arrives as \".
    pattern = pattern.replace(r"|\\[nr]|", r"|\\|")
    ic = False
    if pattern.startswith("(?i)"):
        pattern, ic = pattern[4:], True
    if "(?i)" in pattern:
        pattern, ic = pattern.replace("(?i)", ""), True
    return pattern, ic


def flat(pattern):
    """One Python pattern string, with any ignorecase moved to the front."""
    pat, ic = to_python(pattern)
    re.compile(pat, re.IGNORECASE if ic else 0)
    return ("(?i)" if ic else "") + pat


ADVERSARIAL = ["a" * 50000, "1" * 50000, "1 " * 25000, "1-" * 25000, "aa:" * 16000, "a=" * 25000, "a\n" * 25000,
               "a.a-" * 12500, "\"a\":" * 10000]


def adversarial(keywords):
    """50 KB inputs that make a backtracking pattern show quadratic time: generic runs, and runs of its keywords."""
    out = list(ADVERSARIAL)
    for k in keywords[:4]:
        out += [(k + " ") * (50000 // (len(k) + 1)), (k + "=") * (50000 // (len(k) + 1)), k + " " + "a" * 50000,
                k + "=" + "a" * 50000, k + "\n" + "a\n" * 25000]
    return out


def slow(rx, keywords, limit=0.1):
    """Seconds on the worst adversarial input, if over `limit` (Go's RE2 is linear; Python's engine isn't)."""
    worst = 0.0
    for text in adversarial(keywords):
        t0 = time.perf_counter()
        for _ in rx.finditer(text):
            pass
        worst = max(worst, time.perf_counter() - t0)
        if worst > limit:
            return worst
    return 0.0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--toml", help="a local copy of gitleaks.toml at the pinned commit")
    args = ap.parse_args()
    raw = Path(args.toml).read_bytes() if args.toml else urllib.request.urlopen(URL, timeout=60).read()  # noqa: S310
    cfg = tomllib.loads(raw.decode())
    rules, skipped = [], dict(SKIP)
    for r in cfg["rules"]:
        if r["id"] in SKIP or "regex" not in r or r.get("path"):
            if "regex" not in r or r.get("path"):
                skipped[r["id"]] = "matches file paths, not text"
            continue
        pat, ic = to_python(r["regex"])
        try:
            rx = re.compile(pat, re.IGNORECASE if ic else 0)
        except re.error as e:
            skipped[r["id"]] = f"doesn't compile in Python: {e}"
            continue
        t = slow(rx, [k.lower() for k in r.get("keywords", ())])
        if t:
            skipped[r["id"]] = f"super-linear in Python's regex engine ({t:.1f}s on a 50 KB adversarial input)"
            continue
        allow_rx, stop = [], []
        for al in r.get("allowlists") or []:
            if al.get("regexTarget", "secret") != "secret":
                continue
            allow_rx += [flat(x) for x in al.get("regexes", [])]
            stop += al.get("stopwords", [])
        rules.append((r["id"], pat, ic, float(r.get("entropy", 0)), tuple(k.lower() for k in r.get("keywords", ())),
                      tuple(allow_rx), tuple(s.lower() for s in stop)))
    glob = cfg.get("allowlist") or {}
    lines = [
        f'"""Secret formats from gitleaks {GITLEAKS["tag"]} (commit {GITLEAKS["commit"][:12]}, MIT; see NOTICE).',
        "",
        "Generated by tools/gen_secret_formats.py: don't edit by hand. Each rule: (id, pattern, ignorecase, entropy floor,",
        'keywords, allowlist regexes, allowlist stopwords)."""',
        "",
        f"GITLEAKS = {GITLEAKS!r}",
        "",
        "RULES = [",
        *[f"    {r!r}," for r in rules],
        "]",
        "",
        f"GLOBAL_ALLOW_REGEXES = {tuple(flat(x) for x in glob.get('regexes', ()))!r}",
        "",
        f"GLOBAL_STOPWORDS = {tuple(s.lower() for s in glob.get('stopwords', ()))!r}",
        "",
        "SKIPPED = {",
        *[f"    {k!r}: {v!r}," for k, v in sorted(skipped.items())],
        "}",
        "",
    ]
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"{len(rules)} rules written to {OUT.relative_to(ROOT)}; {len(skipped)} skipped", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
