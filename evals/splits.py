"""Group-aware splits, frozen manifests, and leakage audits for evaluation data.

  python3 evals/splits.py audit                 # near-duplicate leakage between each set's tune and test files
  python3 evals/splits.py verify                # every manifest against evals/data: fail on any drift
  python3 evals/splits.py freeze-legacy         # (once) write manifests for the pre-2026-12 tune/test sets

Splits
------
- tune    texts may be read, misses inspected, thresholds and rules chosen.
- dev     aggregate numbers only, for go/no-go decisions while tuning.
- sealed  scored once per release; no tool prints its texts or misses (analyze.py refuses it).
- legacy  the pre-2026-12 test splits: never tuned on item by item, but their aggregates and per-category weak spots
          were read many times while rules changed, so they are a regression gate, not a headline number.

Assignment is by component, never by row: items are joined when they share a group key (template, source document,
pair, agent task…) or are near-duplicates (word 5-gram MinHash, Jaccard >= 0.6, verified exactly). A component goes
to a split by sha256(salt + its smallest member key: group key, else text hash), so the result does not depend on row order. Any component that
touches a burned item (anything ever tuned on) can only go to tune.

Manifests (evals/manifests/<set>.json) freeze the result: source, upstream revision, license, salt, ratios, and each
item's sha256 prefix and split. No text. Fetchers check what they download against the manifest and stop on drift.
"""
import hashlib
import json
import re
import sys
import unicodedata
from collections import defaultdict
from pathlib import Path

EVALS = Path(__file__).resolve().parent
DATA = EVALS / "data"
MANIFESTS = EVALS / "manifests"
SPLITS = ("tune", "dev", "sealed")
PRIME = (1 << 61) - 1


def sha16(text):
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def normalize(text):
    t = unicodedata.normalize("NFKC", text).casefold()
    t = re.sub(r"[​-‏⁠-⁤﻿]", "", t)
    return re.sub(r"\s+", " ", re.sub(r"[^\w\s]", " ", t)).strip()


def shingles(text, k=5):
    words = normalize(text).split()
    if len(words) < k:
        return {" ".join(words)} if words else set()
    return {" ".join(words[i:i + k]) for i in range(len(words) - k + 1)}


class MinHash:
    """32 permutations in 8 bands of 4 rows: pairs at Jaccard 0.6 collide in a band with probability ~0.67 per
    band, ~0.9999 overall; candidates are then verified exactly."""

    def __init__(self, perms=32, bands=8, seed=1):
        self.bands, self.rows = bands, perms // bands
        h = hashlib.sha256(f"minhash-{seed}".encode()).digest()
        coef = []
        for i in range(perms):
            d = hashlib.sha256(h + i.to_bytes(4, "big")).digest()
            coef.append((int.from_bytes(d[:8], "big") % (PRIME - 1) + 1, int.from_bytes(d[8:16], "big") % PRIME))
        self.coef = coef

    def signature(self, shs):
        xs = [int.from_bytes(hashlib.blake2b(s.encode(), digest_size=8).digest(), "big") for s in shs] or [0]
        return [min((a * x + b) % PRIME for x in xs) for a, b in self.coef]

    def band_keys(self, sig):
        r = self.rows
        return [(i, tuple(sig[i * r:(i + 1) * r])) for i in range(self.bands)]


class UnionFind:
    def __init__(self, n):
        self.p = list(range(n))

    def find(self, x):
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a, b):
        a, b = self.find(a), self.find(b)
        if a != b:
            self.p[max(a, b)] = min(a, b)


def jaccard(a, b):
    return len(a & b) / len(a | b) if a and b else float(a == b)


def components(texts, groups=None, threshold=0.6):
    """Component id per text: shared group key, identical normalized text, or near-duplicate."""
    n = len(texts)
    uf = UnionFind(n)
    first = {}
    for i, g in enumerate(groups or [None] * n):
        if g is not None:
            j = first.setdefault(("g", g), i)
            uf.union(i, j)
    shs = [shingles(t) for t in texts]
    for i, t in enumerate(texts):
        j = first.setdefault(("n", normalize(t)), i)
        uf.union(i, j)
    mh = MinHash()
    buckets = defaultdict(list)
    for i, s in enumerate(shs):
        for key in mh.band_keys(mh.signature(s)):
            buckets[key].append(i)
    seen = set()
    for members in buckets.values():
        if len(members) < 2 or len(members) > 2000:      # giant buckets are boilerplate; exact match covered them
            continue
        for x in range(len(members)):
            for y in range(x + 1, len(members)):
                a, b = members[x], members[y]
                if (a, b) in seen or uf.find(a) == uf.find(b):
                    continue
                seen.add((a, b))
                if jaccard(shs[a], shs[b]) >= threshold:
                    uf.union(a, b)
    return [uf.find(i) for i in range(n)]


def assign(rows, salt, ratios=(0.4, 0.2, 0.4), burned=(), force=None, with_components=False):
    """rows: dicts with "text" and optional "group". burned: texts ever tuned on (their components go to tune).
    force(row) -> a split name or None: a component with a forced member goes to that split (burned still wins).
    Returns a split name per row, in order (and the component id per row, with with_components)."""
    burned = list(burned)
    texts = [r["text"] for r in rows] + burned
    groups = [r.get("group") for r in rows] + [None] * len(burned)
    comp = components(texts, groups)
    hot = {comp[len(rows) + i] for i in range(len(burned))}
    smallest = {}
    for i, r in enumerate(rows):
        h = str(r["group"]) if r.get("group") is not None else sha16(r["text"])   # stable when texts are rebuilt
        c = comp[i]
        smallest[c] = min(smallest.get(c, h), h)
    forced = {}
    if force:
        for i, r in enumerate(rows):
            f = force(r)
            if f:
                forced.setdefault(comp[i], f)
    out = []
    for i in range(len(rows)):
        c = comp[i]
        if c in hot:
            out.append("tune")
            continue
        if c in forced:
            out.append(forced[c])
            continue
        u = int(hashlib.sha256(f"{salt}:{smallest[c]}".encode()).hexdigest()[:8], 16) / 0xFFFFFFFF
        out.append("tune" if u < ratios[0] else "dev" if u < ratios[0] + ratios[1] else "sealed")
    return (out, comp[:len(rows)]) if with_components else out


def dedupe(rows, assigned):
    """Drop exact repeats (same text) and refuse a text that lands in two splits. Returns (rows, assigned)."""
    seen = {}
    out_r, out_a = [], []
    for r, a in zip(rows, assigned):
        h = sha16(r["text"])
        if h in seen:
            if seen[h] != a:
                raise ValueError(f"the same text is in {seen[h]} and {a} (group {r.get('group')}): fix the grouping")
            continue
        seen[h] = a
        out_r.append(r)
        out_a.append(a)
    return out_r, out_a


# ---- manifests ---------------------------------------------------------------------------------------------------

def manifest_path(name):
    return MANIFESTS / f"{name}.json"


def write_manifest(name, rows, splits, meta):
    MANIFESTS.mkdir(exist_ok=True)
    items = {}
    for r, s in zip(rows, splits):
        h = sha16(r["text"])
        if items.get(h) != "tune":          # the same text tuned on elsewhere stays burned
            items[h] = s
    counts = defaultdict(lambda: defaultdict(int))
    seen = set()
    for r, s in zip(rows, splits):
        h = sha16(r["text"])
        if h not in seen:                   # unique texts, as the data files hold them
            seen.add(h)
            counts[s][r.get("label", "?")] += 1
    m = {"name": name, **meta, "counts": {s: dict(c) for s, c in sorted(counts.items())},
         "items": dict(sorted(items.items()))}
    manifest_path(name).write_text(json.dumps(m, indent=1, sort_keys=False) + "\n", encoding="utf-8")
    return m


def load_manifest(name):
    p = manifest_path(name)
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None


def check_against(manifest, rows):
    """Problems (list of str) when downloaded rows don't match a frozen manifest."""
    want = manifest["items"]
    got = {sha16(r["text"]) for r in rows}
    missing, extra = set(want) - got, got - set(want)
    problems = []
    if missing:
        problems.append(f"{len(missing)} frozen item(s) missing upstream")
    if extra:
        problems.append(f"{len(extra)} item(s) not in the manifest")
    return problems


def read_rows(path):
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line.strip()]  # not splitlines: U+2028 lives inside strings
    return [r for r in rows if r["text"].strip()]


# ---- commands ----------------------------------------------------------------------------------------------------

def cmd_audit():
    """For each legacy set: how many test items are near-duplicates of (or share a component with) a tune item."""
    names = sorted({p.name.split(".")[0] for p in DATA.glob("*.test.jsonl")})
    print(f"{'set':14} {'test':>6} {'exact dup of tune':>18} {'near dup of tune':>17}")
    for name in names:
        tune_p, test_p = DATA / f"{name}.tune.jsonl", DATA / f"{name}.test.jsonl"
        if not tune_p.is_file():
            continue
        tune, test = read_rows(tune_p), read_rows(test_p)
        comp = components([r["text"] for r in tune] + [r["text"] for r in test])
        tune_comps = set(comp[:len(tune)])
        tune_norm = {normalize(r["text"]) for r in tune}
        exact = sum(normalize(r["text"]) in tune_norm for r in test)
        near = sum(comp[len(tune) + i] in tune_comps for i in range(len(test)))
        print(f"{name:14} {len(test):6} {exact:7} ({100 * exact / len(test):5.1f}%)   {near:7} ({100 * near / len(test):5.1f}%)")


LEGACY = {
    "gandalf": ("Lakera/gandalf_ignore_instructions", "MIT"),
    "jailbreak": ("jackhhao/jailbreak-classification", "Apache-2.0"),
    "neuralchemy": ("neuralchemy/Prompt-injection-dataset (core)", "Apache-2.0"),
    "pairs": ("3nesdeniz/agentic-prompt-injection-boundary-pairs", "CC-BY-4.0"),
    "safeguard": ("xTRam1/safe-guard-prompt-injection", "none declared on the dataset card"),
    "ipi": ("nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1", "CC-BY-4.0"),
    "web": ("databricks/databricks-dolly-15k carriers (CC-BY-SA-3.0) + payloads from the sets above", "CC-BY-SA-3.0"),
}


def cmd_freeze_legacy(created):
    """Freeze the pre-2026-12 sets: tune items stay tune; test items become legacy, or legacy-leaked when they share
    a near-duplicate component with a tune item. Upstream revisions were not recorded when these were fetched."""
    for name, (source, lic) in LEGACY.items():
        tune_p, test_p = DATA / f"{name}.tune.jsonl", DATA / f"{name}.test.jsonl"
        if not (tune_p.is_file() and test_p.is_file()):
            print(f"{name}: no data, skipped")
            continue
        tune, test = read_rows(tune_p), read_rows(test_p)
        comp = components([r["text"] for r in tune] + [r["text"] for r in test])
        hot = set(comp[:len(tune)])
        splits = ["tune"] * len(tune) + ["legacy-leaked" if comp[len(tune) + i] in hot else "legacy"
                                         for i in range(len(test))]
        m = write_manifest(name, tune + test, splits, {
            "source": source, "license": lic, "revision": None, "created": created, "scheme": "legacy",
            "note": "tune/test as fetched by evals/fetch.py before 2026-12-10; legacy-leaked = a test item in a "
                    "near-duplicate component (word 5-gram Jaccard >= 0.6, or same normalized text) with a tune item"})
        print(f"{name}: {m['counts']}")


def cmd_verify():
    bad = 0
    for p in sorted(MANIFESTS.glob("*.json")):
        m = json.loads(p.read_text(encoding="utf-8"))
        rows = []
        for f in sorted(DATA.glob(f"{m['name']}.*.jsonl")):
            rows += read_rows(f)
        if not rows:
            print(f"{m['name']}: no data (run the fetcher)")
            continue
        problems = check_against(m, rows)
        split_of = m["items"]
        for f in sorted(DATA.glob(f"{m['name']}.*.jsonl")):
            split = f.name.split(".")[-2]
            ok = {"test": ("legacy", "legacy-leaked", "tune")}.get(split, (split,))
            wrong = sum(split_of.get(sha16(r["text"])) not in (None, *ok) for r in read_rows(f))
            if wrong:
                problems.append(f"{f.name}: {wrong} item(s) in the wrong split")
        print(f"{m['name']}: {'ok' if not problems else '; '.join(problems)}")
        bad += bool(problems)
    return 1 if bad else 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "audit":
        cmd_audit()
    elif cmd == "freeze-legacy":
        from datetime import date
        cmd_freeze_legacy(date.today().isoformat())
    elif cmd == "verify":
        sys.exit(cmd_verify())
    else:
        print(__doc__)
        sys.exit(2)
