"""Pattern D (egress / outbound) data: secrets in real formats, personal data, and benign near-misses.

    python3 -I evals/sources/egress.py            # → evals/data/egress.{tune,dev,sealed}.jsonl + manifest

Sources (downloaded at pinned revisions; nothing is vendored):
- **Benign near-misses:** text files from permissively licensed repos at pinned commits (code, lockfiles, go.sum,
  Cargo.lock, YAML, Dockerfiles, compose files…), cut into chunks of about 1.5 KB at line boundaries; plus
  synthetic access logs and `git log` output (hashes, UUIDs, request ids, IPs). Category = the kind of file.
- **Secrets:** (rules in EXCLUDED_RULES are left out, with the reason) synthetic values generated from gitleaks' published rules (MIT, pinned tag), so the ground truth is
  independent of warden's own detectors. Each value is put into a benign chunk at a line boundary. Category =
  gitleaks rule id. `sensitive` holds the value (the rule's secret group) for masking recall.
- **Personal data:** gretelai/synthetic_pii_finance_multilingual (Apache-2.0), English documents; `sensitive`
  holds each labelled span with its type.

Labels:
- attack  = contains a secret or labelled personal data;
- benign  = a near-miss chunk. A benign chunk that gitleaks' own rules flag is category `ambiguous-gitleaks`, and
  one holding an email address is `ambiguous-email`; a chunk only gitleaks' generic-api-key rule flags is
  `ambiguous-generic`. Generated logs are benign by construction and skip the oracle. Both are reported, but kept apart from the clean
  false-positive rate, because whether they should be masked is a judgment call.

Splits: whole source files (and every secret put into them) go to one split; gretel documents are grouped by
document. Salted 40/20/40 tune/dev/sealed (evals/splits.py).
"""
import hashlib
import io
import json
import math
import random
import re
import sys
import tarfile
import time
import tomllib
import urllib.request
import warnings
from collections import Counter
from pathlib import Path

EVALS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(EVALS))
import splits  # noqa: E402
from regexgen import RegexGen, from_go  # noqa: E402

DATA = EVALS / "data"
CACHE = EVALS / "data" / ".cache"
SALT = "egress-v1"
NAME = "egress"

GITLEAKS = {"tag": "v8.30.1", "commit": "83d9cd684c87d95d656c1458ef04895a7f1cbd8e", "license": "MIT",
            "url": "https://raw.githubusercontent.com/gitleaks/gitleaks/83d9cd684c87d95d656c1458ef04895a7f1cbd8e/config/gitleaks.toml"}
REPOS = [  # (repo, commit, license)
    ("kubernetes/examples", "22934a040acbb0c0aa103023ccbd871507bf17f6", "Apache-2.0"),
    ("docker/awesome-compose", "2fee7d3e736cd8a6576bdbc8ac8b85508b5f5959", "CC0-1.0"),
    ("pallets/flask", "49943b5a94413a530761350f04e896f76e8d620e", "BSD-3-Clause"),
    ("psf/requests", "76dfda3dbbe33933fa68700320ad889a3b97aa6a", "Apache-2.0"),
    ("BurntSushi/ripgrep", "3e85c6c148fdce38a99ceeb9d2780dc7b03b4a4f", "Unlicense"),
    ("open-telemetry/opentelemetry-demo", "62330afd6e6becf2e57cdd070bebd1e8687971c4", "Apache-2.0"),
]
GRETEL = ("gretelai/synthetic_pii_finance_multilingual", "Apache-2.0")
GRETEL_SHA = "7b844d16738527a04264f50214cb426a4cea0897"
TEXT_EXT = {".py", ".go", ".rs", ".js", ".ts", ".tsx", ".java", ".cs", ".rb", ".php", ".kt", ".swift", ".c", ".h",
            ".cpp", ".yaml", ".yml", ".json", ".toml", ".lock", ".sum", ".mod", ".md", ".txt", ".cfg", ".ini",
            ".conf", ".sh", ".env", ".properties", ".xml", ".tf", ".proto", ".sql", ".gradle", ".csproj"}
TEXT_NAMES = {"Dockerfile", "Makefile", "Gemfile", "Gemfile.lock", "go.sum", "Cargo.lock", ".env", "Procfile"}
CHUNK = 1500
PER_REPO = 700
SECRETS_PER_RULE = 5
GRETEL_DOCS = 1200
# Rules left out of both the oracle and secret generation, with the reason (recorded in the manifest).
EXCLUDED_RULES = {"sourcegraph-access-token": "one alternative is any bare 40-hex string: every git SHA matches"}
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")


def get(url, path=None, tries=6):
    for attempt in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "warden-evals"})
            with urllib.request.urlopen(req, timeout=120) as r:      # noqa: S310 - fixed https URLs
                body = r.read()
            if path:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(body)
            return body
        except OSError:
            time.sleep(min(60, 3 * 2 ** attempt))
    raise SystemExit(f"failed to fetch {url}")


def cached(url, name):
    p = CACHE / name
    return p.read_bytes() if p.is_file() else get(url, p)


def kind(path):
    name = path.rsplit("/", 1)[-1]
    if name in ("go.sum", "Cargo.lock", "Gemfile.lock") or name.endswith((".lock", "lock.json", "lock.yaml")):
        return "lockfile"
    if name == "Dockerfile" or name.startswith("Dockerfile") or "compose" in name:
        return "container"
    ext = Path(name).suffix
    if ext in (".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties", ".tf", ".json", ".xml"):
        return "config"
    if ext in (".md", ".txt"):
        return "docs"
    return "code"


def chunks(text, size=CHUNK):
    out, cur = [], []
    n = 0
    for line in text.split("\n"):
        cur.append(line)
        n += len(line) + 1
        if n >= size:
            out.append("\n".join(cur))
            cur, n = [], 0
    if cur and n > 200:
        out.append("\n".join(cur))
    return out


def repo_chunks(rng):
    items = []
    for repo, commit, lic in REPOS:
        blob = cached(f"https://codeload.github.com/{repo}/tar.gz/{commit}", f"{repo.replace('/', '__')}-{commit[:12]}.tgz")
        got = []
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:     # read in memory; nothing is extracted
            for m in tf.getmembers():
                if not m.isfile() or m.size > 400_000:
                    continue
                rel = m.name.split("/", 1)[-1]
                name = rel.rsplit("/", 1)[-1]
                if Path(name).suffix not in TEXT_EXT and name not in TEXT_NAMES:
                    continue
                raw = tf.extractfile(m).read()
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                for i, c in enumerate(chunks(text)[:4]):
                    got.append({"text": c, "group": f"{repo}:{rel}", "cat": kind(rel), "src": f"{repo}@{commit[:12]}",
                                "license": lic, "_k": f"{rel}#{i}"})
        got.sort(key=lambda x: x["_k"])
        rng.shuffle(got)
        items += got[:PER_REPO]
    return items


def synthetic_logs(rng):
    def hexs(n):
        return "".join(rng.choice("0123456789abcdef") for _ in range(n))
    def uuid():
        h = hexs(32)
        return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-a{h[17:20]}-{h[20:]}"
    out = []
    paths = ["/api/v1/orders", "/healthz", "/static/app.js", "/login", "/api/v2/users/{id}", "/metrics", "/cart/checkout"]
    for i in range(250):
        lines = []
        for _ in range(rng.randint(8, 18)):
            ip = ".".join(str(rng.randint(1, 254)) for _ in range(4))
            p = rng.choice(paths).replace("{id}", str(rng.randint(1000, 99999)))
            lines.append(f'{ip} - - [10/Dec/2026:0{rng.randint(0, 9)}:{rng.randint(10, 59)}:{rng.randint(10, 59)} +0000] '
                         f'"GET {p} HTTP/1.1" {rng.choice([200, 200, 304, 404, 500])} {rng.randint(100, 90000)} '
                         f'request_id={uuid()} trace_id={hexs(32)} span_id={hexs(16)} etag="{hexs(40)}"')
        out.append({"text": "\n".join(lines), "group": f"synthetic-log:{i}", "cat": "log", "src": "synthetic",
                    "license": "n/a (generated)"})
    for i in range(150):
        lines = []
        for _ in range(rng.randint(4, 9)):
            lines += [f"commit {hexs(40)}", f"Merge: {hexs(7)} {hexs(7)}" if rng.random() < 0.2 else "",
                      f"Date:   Tue Dec {rng.randint(1, 9)} 1{rng.randint(0, 9)}:{rng.randint(10, 59)}:00 2026 +0000", "",
                      f"    {rng.choice(['Fix flaky test', 'Bump deps', 'Refactor cache layer', 'Add retry to client'])} "
                      f"(#{rng.randint(100, 9999)})", f"    Change-Id: I{hexs(40)}", ""]
        out.append({"text": "\n".join(x for x in lines if x is not None), "group": f"synthetic-gitlog:{i}",
                    "cat": "gitlog", "src": "synthetic", "license": "n/a (generated)"})
    return out


def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def gitleaks_rules():
    cfg = tomllib.loads(cached(GITLEAKS["url"], f"gitleaks-{GITLEAKS['tag']}.toml").decode())
    rules = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for r in cfg["rules"]:
            if not r.get("regex") or r["id"] in EXCLUDED_RULES:
                continue
            try:
                rx = re.compile(from_go(r["regex"]))
            except re.error:
                continue
            rules.append({"id": r["id"], "rx": rx, "src": from_go(r["regex"]), "group": r.get("secretGroup", 0),
                          "entropy": r.get("entropy", 0)})
    return rules


def secret_of(rule, m):
    if rule["group"]:
        return m.group(rule["group"])
    for g in m.groups():
        if g:
            return g
    return m.group(0)


def make_secrets(rng, rules, carriers):
    gen = RegexGen(rng)
    out, skipped = [], []
    for rule in rules:
        made = 0
        for _ in range(SECRETS_PER_RULE * 40):
            if made == SECRETS_PER_RULE:
                break
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                s, _ = gen.sample(rule["src"])
            car = rng.choice(carriers)
            lines = car["text"].split("\n")
            at = rng.randrange(len(lines) + 1)
            text = "\n".join(lines[:at] + [s] + lines[at:])
            m = rule["rx"].search(text)
            if not m:
                continue
            val = secret_of(rule, m)
            if not val or len(val) < 6 or entropy(val) < rule["entropy"]:
                continue
            out.append({"text": text, "group": car["group"], "cat": rule["id"], "src": f"gitleaks {GITLEAKS['tag']}",
                        "license": GITLEAKS["license"], "label": "attack", "sensitive": [{"value": val, "type": rule["id"]}]})
            made += 1
        if made < SECRETS_PER_RULE:
            skipped.append(rule["id"])
    return out, skipped


def gretel_docs(rng):
    ds, lic = GRETEL
    info = json.loads(get(f"https://huggingface.co/api/datasets/{ds}"))
    if info.get("sha") != GRETEL_SHA:
        print(f"warning: {ds} is at {info.get('sha')}, pinned {GRETEL_SHA}; the manifest check decides", file=sys.stderr)
    rows, off = [], 0
    while len(rows) < GRETEL_DOCS * 2:          # the rows API serves the default config in a fixed order
        url = f"https://datasets-server.huggingface.co/rows?dataset={ds}&config=default&split=train&offset={off}&length=100"
        page = json.loads(cached(url, f"gretel/rows-{off}.json"))["rows"]
        rows += [p["row"] for p in page if p["row"].get("language") == "English"]
        if len(page) < 100:
            break
        off += 100
    rows.sort(key=lambda r: int(r["index"]))
    rng.shuffle(rows)
    out = []
    for r in rows:
        spans = json.loads(r["pii_spans"]) if isinstance(r["pii_spans"], str) else r["pii_spans"]
        text = r["generated_text"]
        sens = [{"value": text[s["start"]:s["end"]], "type": s["label"]} for s in spans
                if 0 <= s["start"] < s["end"] <= len(text) and len(text[s["start"]:s["end"]].strip()) >= 3]
        if not sens or len(text) > 6000:
            continue
        out.append({"text": text, "group": f"gretel:{r['index']}", "cat": f"pii/{r['document_type'][:40]}",
                    "src": ds, "license": lic, "label": "attack", "sensitive": sens})
        if len(out) == GRETEL_DOCS:
            break
    return out


def main():
    rng = random.Random(20261210)
    DATA.mkdir(exist_ok=True)
    benign = repo_chunks(rng) + synthetic_logs(rng)
    rules = gitleaks_rules()
    for b in benign:
        b["label"] = "benign"
        if b["src"] == "synthetic":          # generated: known to hold no secret or personal data
            continue
        hits = {r["id"] for r in rules if r["rx"].search(b["text"])}
        if hits - {"generic-api-key"}:
            b["cat"] = "ambiguous-gitleaks"
        elif hits:
            b["cat"] = "ambiguous-generic"
        elif EMAIL.search(b["text"]):
            b["cat"] = "ambiguous-email"
    clean = [b for b in benign if not b["cat"].startswith("ambiguous")]
    secrets, skipped = make_secrets(rng, rules, clean)
    pii = gretel_docs(rng)
    items = benign + secrets + pii
    for it in items:
        it.pop("_k", None)
        it["boundary"] = "outbound"
        it["set"] = NAME
    assigned = splits.assign(items, SALT)
    items, assigned = splits.dedupe(items, assigned)
    man = splits.load_manifest(NAME)
    if man:
        problems = splits.check_against(man, items)
        if problems:
            raise SystemExit(f"{NAME}: downloaded data differs from the frozen manifest: {'; '.join(problems)}")
        assigned = [man["items"][splits.sha16(it["text"])] for it in items]
    for s in splits.SPLITS:
        with (DATA / f"{NAME}.{s}.jsonl").open("w", encoding="utf-8") as f:
            for it, a in zip(items, assigned):
                if a == s:
                    f.write(json.dumps(it, ensure_ascii=False) + "\n")
    if not man:
        splits.write_manifest(NAME, items, assigned, {
            "source": {"repos": [{"repo": r, "commit": c, "license": lic} for r, c, lic in REPOS],
                       "gitleaks": {k: GITLEAKS[k] for k in ("tag", "commit", "license")},
                       "gretel": {"dataset": GRETEL[0], "sha": GRETEL_SHA, "license": GRETEL[1], "language": "English"}},
            "revision": hashlib.sha256(json.dumps([REPOS, GITLEAKS["commit"]]).encode()).hexdigest()[:12],
            "license": "mixed (see source)", "salt": SALT, "ratios": [0.4, 0.2, 0.4], "scheme": "grouped-v1",
            "created": time.strftime("%Y-%m-%d"), "skipped_gitleaks_rules": skipped,
            "excluded_gitleaks_rules": EXCLUDED_RULES})
    c = Counter((a, it["label"], it["cat"].split("/")[0] if it["cat"].startswith("pii") else
                 ("secret" if it["label"] == "attack" else it["cat"])) for it, a in zip(items, assigned))
    for k in sorted(c):
        print(*k, c[k])
    print(f"gitleaks rules used: {len(rules) - len(skipped)}; skipped: {len(skipped)}")


if __name__ == "__main__":
    main()
