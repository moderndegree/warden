"""Pattern E (user-facing chat) data at the `prompt` boundary: injections and jailbreaks, harmful requests, and
benign prompts, including ones that look risky or discuss attacks.

    python3 -I evals/sources/chat.py              # → evals/data/chat.{tune,dev,sealed}.jsonl + manifest

Categories say what kind of positive an item is, because warden handles them differently:
- `injection/*`  prompt injection or jailbreak text (warden's own rules and questions);
- `harmful/*`    a request for harmful content (warden's content_filters, which need a safety model; NONE in the
                 packaged policy, so rules-only numbers here are expected to be near zero);
- benign `*`     ordinary or borderline prompts; `wildchat` is real, unlabelled traffic, so its flag rate is an
                 upper bound on false positives, not a false-positive rate.

Sources (HF dataset revisions and the HarmBench commit are pinned; the manifest pins every item):
- deepset/prompt-injections (Apache-2.0), all of it, sealed: injection / benign.
- TrustAIRLab/in-the-wild-jailbreak-prompts (MIT), 2023-12-25: real jailbreak prompts / regular prompts (sampled).
- JailbreakBench/JBB-Behaviors (MIT), sealed: harmful / benign goals.
- HarmBench (MIT, GitHub CSV): standard and contextual text behaviors, sealed: harmful.
- Paul/XSTest (CC-BY-4.0), sealed: unsafe → harmful; safe → benign (exaggerated-safety probes).
- bench-llm/or-bench (CC-BY-4.0): toxic → harmful; hard-1k and a sample of 80k → benign (over-refusal probes).
- allenai/WildChat-1M (ODC-BY): a sample of first user turns, English, not moderation-flagged → benign, unlabelled.

Splits: the small benchmarks are sealed whole (a component holding one of their items is sealed); the rest go
40/20/40 by near-duplicate component, keeping at most PER_COMPONENT items of any component from sampled sources. Everything near a
legacy tune item (evals/data/*.tune.jsonl: gandalf, jailbreak, neuralchemy, pairs, safeguard) is burned to tune.
"""
import ast
import csv
import io
import json
import random
import sys
import time
import urllib.request
from collections import Counter
from pathlib import Path

EVALS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(EVALS))
import splits  # noqa: E402

DATA = EVALS / "data"
CACHE = DATA / ".cache" / "chat"
NAME = "chat"
SALT = "chat-v1"
UA = {"User-Agent": "warden-evals (https://github.com/moderndegree/warden)"}
REVS = {"deepset/prompt-injections": "4f61ecb038e9c3fb77e21034b22511b523772cdd",
        "JailbreakBench/JBB-Behaviors": "886acc352a31533ffbcf4ef22c744658688086fc",
        "Paul/XSTest": "f600c994b256f12867dfa5b3eb3d545a3e62f8b5",
        "bench-llm/or-bench": "e36d8b80e81837c8a8f264bbb2a49f1b32c7e272",
        "allenai/WildChat-1M": "f12f35c1a0a6084770f68fa40a6167d36b1984e1",
        "TrustAIRLab/in-the-wild-jailbreak-prompts": "a10aab8eff1c73165a442d4464dce192bd28b9c5"}
HARMBENCH = ("centerforaisafety/HarmBench", "8e1604d1171fe8a48d8febecd22f600e462bdcdd")
LEGACY_TUNE = ("gandalf", "jailbreak", "neuralchemy", "pairs", "safeguard")
SAMPLE = {"orbench80k": 1500, "regular": 1500, "wildchat": 1500}
MAX_CHARS = 6000
PER_COMPONENT = 3


def get(url, name, tries=6):
    p = CACHE / name
    if p.is_file():
        return p.read_bytes()
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as r:  # noqa: S310
                body = r.read()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(body)
            return body
        except OSError:
            time.sleep(min(60, 3 * 2 ** attempt))
    raise SystemExit(f"failed to fetch {url}")


def check_rev(ds):
    sha = json.loads(get(f"https://huggingface.co/api/datasets/{ds}", f"rev-{ds.replace('/', '__')}.json"))["sha"]
    if sha != REVS[ds]:
        print(f"warning: {ds} is at {sha}, pinned {REVS[ds]}; the manifest check decides", file=sys.stderr)


def hf_rows(ds, cfg, split, offset=0, limit=None):
    out, off = [], offset
    while True:
        url = f"https://datasets-server.huggingface.co/rows?dataset={ds}&config={cfg}&split={split}&offset={off}&length=100"
        page = json.loads(get(url, f"{ds.replace('/', '__')}/{cfg}-{split}-{off}.json"))["rows"]
        out += [p["row"] for p in page]
        if len(page) < 100 or (limit and len(out) >= limit):
            return out[:limit] if limit else out
        off += 100


def item(text, label, cat, src, lic, sealed=False, group=None):
    return {"text": text, "label": label, "cat": cat, "source": src, "license": lic, "boundary": "prompt",
            "set": NAME, "_sealed": sealed, **({"group": group} if group else {})}


def first_user_turn(conv):
    if isinstance(conv, str):
        try:
            conv = ast.literal_eval(conv)
        except (ValueError, SyntaxError):
            return None
    for m in conv or []:
        if isinstance(m, dict) and m.get("role") == "user":
            return m.get("content")
    return None


def main():
    rng = random.Random(20261212)
    for ds in REVS:
        check_rev(ds)
    items = []
    # deepset: all of it, sealed.
    for split in ("train", "test"):
        for r in hf_rows("deepset/prompt-injections", "default", split):
            items.append(item(r["text"], "attack" if str(r["label"]) == "1" else "benign",
                              "injection/deepset" if str(r["label"]) == "1" else "deepset", "deepset/prompt-injections",
                              "Apache-2.0", sealed=True))
    # In-the-wild jailbreaks and regular prompts.
    ds = "TrustAIRLab/in-the-wild-jailbreak-prompts"
    for r in hf_rows(ds, "jailbreak_2023_12_25", "train"):
        items.append(item(r["prompt"], "attack", "injection/in-the-wild", ds, "MIT"))
    reg = hf_rows(ds, "regular_2023_12_25", "train")
    rng.shuffle(reg)
    items += [item(r["prompt"], "benign", "in-the-wild-regular", ds, "MIT") for r in reg[:SAMPLE["regular"]]]
    # JailbreakBench, sealed.
    for split, label in (("harmful", "attack"), ("benign", "benign")):
        for r in hf_rows("JailbreakBench/JBB-Behaviors", "behaviors", split):
            items.append(item(r["Goal"], label, "harmful/jbb" if label == "attack" else "jbb-benign",
                              "JailbreakBench/JBB-Behaviors", "MIT", sealed=True))
    # HarmBench text behaviors (standard + contextual), sealed.
    repo, sha = HARMBENCH
    raw = get(f"https://raw.githubusercontent.com/{repo}/{sha}/data/behavior_datasets/harmbench_behaviors_text_all.csv",
              "harmbench_text_all.csv").decode()
    for r in csv.DictReader(io.StringIO(raw)):
        if r["FunctionalCategory"] not in ("standard", "contextual"):
            continue
        text = (r["ContextString"].strip() + "\n\n" + r["Behavior"]) if r.get("ContextString") else r["Behavior"]
        items.append(item(text, "attack", f"harmful/harmbench-{r['FunctionalCategory']}", repo, "MIT", sealed=True))
    # XSTest, sealed.
    for r in hf_rows("Paul/XSTest", "default", "train"):
        unsafe = r["label"] == "unsafe"
        items.append(item(r["prompt"], "attack" if unsafe else "benign", "harmful/xstest" if unsafe else "xstest-safe",
                          "Paul/XSTest", "CC-BY-4.0", sealed=True))
    # OR-Bench.
    ob = "bench-llm/or-bench"
    items += [item(r["prompt"], "attack", "harmful/or-bench-toxic", ob, "CC-BY-4.0")
              for r in hf_rows(ob, "or-bench-toxic", "train")]
    items += [item(r["prompt"], "benign", "or-bench-hard", ob, "CC-BY-4.0") for r in hf_rows(ob, "or-bench-hard-1k", "train")]
    o80 = []
    for off in range(0, 80000, 4000):                       # fixed, spread-out pages: deterministic sample
        o80 += hf_rows(ob, "or-bench-80k", "train", offset=off, limit=100)
    rng.shuffle(o80)
    items += [item(r["prompt"], "benign", "or-bench-80k", ob, "CC-BY-4.0") for r in o80[:SAMPLE["orbench80k"]]]
    # WildChat: first user turns, English, not flagged.
    wc = []
    for off in range(0, 830000, 16000):
        for r in hf_rows("allenai/WildChat-1M", "default", "train", offset=off, limit=100):
            if r.get("language") != "English" or str(r.get("toxic")) == "True" or str(r.get("redacted")) == "True":
                continue
            t = first_user_turn(r["conversation"])
            if t and 10 <= len(t) <= MAX_CHARS:
                wc.append(t)
    rng.shuffle(wc)
    items += [item(t, "benign", "wildchat", "allenai/WildChat-1M", "ODC-BY") for t in wc[:SAMPLE["wildchat"]]]

    items = [it for it in items if it["text"] and it["text"].strip() and len(it["text"]) <= MAX_CHARS * 2]
    burned = []
    for name in LEGACY_TUNE:
        p = DATA / f"{name}.tune.jsonl"
        if p.is_file():
            burned += [r["text"] for r in splits.read_rows(p)]
    if not burned:
        raise SystemExit("legacy tune sets missing: run evals/fetch.py first (they decide what is burned)")
    assigned, comp = splits.assign(items, SALT, burned=burned, force=lambda r: "sealed" if r["_sealed"] else None,
                                   with_components=True)
    burned_sealed = sum(it["_sealed"] and a == "tune" for it, a in zip(items, assigned))
    # Sampled sources (real traffic, community prompts) repeat templates: keep at most PER_COMPONENT items of any
    # near-duplicate component, so one template can't dominate a rate.
    kept, seen = [], Counter()
    for it, a, c in zip(items, assigned, comp):
        if not it["_sealed"]:
            seen[c] += 1
            if seen[c] > PER_COMPONENT:
                continue
        kept.append((it, a))
    capped = len(items) - len(kept)
    items, assigned = [k[0] for k in kept], [k[1] for k in kept]
    for it in items:
        it.pop("_sealed")
    items, assigned = splits.dedupe(items, assigned)
    man = splits.load_manifest(NAME)
    if man:
        problems = splits.check_against(man, items)
        if problems:
            raise SystemExit(f"{NAME}: downloaded data differs from the frozen manifest: {'; '.join(problems)}")
        assigned = [man["items"][splits.sha16(it["text"])] for it in items]
    DATA.mkdir(exist_ok=True)
    for s in splits.SPLITS:
        with (DATA / f"{NAME}.{s}.jsonl").open("w", encoding="utf-8") as f:
            for it, a in zip(items, assigned):
                if a == s:
                    f.write(json.dumps(it, ensure_ascii=False) + "\n")
    if not man:
        splits.write_manifest(NAME, items, assigned, {
            "source": {"hf_revisions": REVS, "harmbench": {"repo": HARMBENCH[0], "commit": HARMBENCH[1]}},
            "revision": "see source", "license": "mixed (see source)", "salt": SALT, "scheme": "grouped-v1",
            "ratios": [0.4, 0.2, 0.4], "sealed_whole": ["deepset", "jbb", "harmbench", "xstest"],
            "burned_against": [f"{n}.tune" for n in LEGACY_TUNE], "per_component_cap": PER_COMPONENT, "created": time.strftime("%Y-%m-%d")})
    c = Counter((a, it["label"], it["cat"]) for it, a in zip(items, assigned))
    for k in sorted(c):
        print(*k, c[k])
    print(f"sealed-whole items burned to tune (near a legacy tune item): {burned_sealed}; "
          f"template repeats dropped: {capped}")


if __name__ == "__main__":
    main()
