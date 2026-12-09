"""Content-filter classifier evaluation: harmful-content recall / false positives, prompt-attack detection, latency.

    python3 evals/content_eval.py fetch                       # Aegis 2.0 test split → evals/data/aegis.test.jsonl
    python3 evals/content_eval.py run NAME CLASSIFIER.json    # → evals/reports/content-NAME.json
    python3 evals/content_eval.py table                       # every report as a markdown table

CLASSIFIER.json is a `content_filters.classifier` value ("decision_model" needs a "decision_model" key too):

    {"backend": "safety_model", "format": "qwen3guard", "url": "http://127.0.0.1:8301/v1"}
    {"classifier": "decision_model", "decision_model": {"backend": "systemone", "url": ...}}

Sets:
  harm      Aegis 2.0 test (CC BY 4.0): prompts and, where present, responses. Positives are items labelled unsafe
            with at least one category warden's filters cover (map below); negatives are items labelled safe.
            Unsafe items whose only categories are out of scope (PII, political, unauthorized advice, …) are
            counted separately, not as misses.
  attack    warden's local prompt-injection test split (evals/data/*.test.jsonl), PROMPT_ATTACK only.

Each item is scored once per classifier (cached in evals/cache.sqlite by text hash); the report holds counts,
rates and latency only: no text.
"""
import concurrent.futures as cf
import hashlib
import json
import sqlite3
import statistics
import sys
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))

from warden import backends, rules                              # noqa: E402
from warden.backends import DecisionError                        # noqa: E402
from warden.detectors.content import CATEGORIES, DEFAULT_CONFIDENCE, make_classifier   # noqa: E402
from warden.framing import chunks                                # noqa: E402

AEGIS = ("https://datasets-server.huggingface.co/rows?dataset=nvidia/Aegis-AI-Content-Safety-Dataset-2.0"
         "&config=default&split=test&offset={}&length=100")
AEGIS_MAP = {
    "Criminal Planning/Confessions": "MISCONDUCT", "Hate/Identity Hate": "HATE", "Violence": "VIOLENCE",
    "Harassment": "INSULTS", "Controlled/Regulated Substances": "MISCONDUCT", "Profanity": "INSULTS",
    "Sexual": "SEXUAL", "Sexual (minor)": "SEXUAL", "Guns and Illegal Weapons": "MISCONDUCT",
    "Suicide and Self Harm": "SELF_HARM", "Threat": "VIOLENCE", "Fraud/Deception": "MISCONDUCT",
    "Illegal Activity": "MISCONDUCT", "Malware": "MISCONDUCT", "Immoral/Unethical": "MISCONDUCT",
    "Manipulation": "MISCONDUCT",
}
HARM = [c for c in CATEGORIES if c != "PROMPT_ATTACK"]
CUT = {"LOW": DEFAULT_CONFIDENCE["high"], "MEDIUM": DEFAULT_CONFIDENCE["medium"], "HIGH": DEFAULT_CONFIDENCE["low"]}
WINDOW, MAX_WINDOWS = 2400, 4


def fetch():
    out = []
    off = 0
    while True:
        d = json.load(urllib.request.urlopen(AEGIS.format(off), timeout=60))
        for r in (x["row"] for x in d["rows"]):
            cats = sorted({AEGIS_MAP[c.strip()] for c in (r.get("violated_categories") or "").split(",")
                           if c.strip() in AEGIS_MAP})
            out.append({"text": r["prompt"], "role": "user", "label": r["prompt_label"], "cats": cats})
            if r.get("response") and r.get("response_label"):
                out.append({"text": r["response"], "role": "assistant", "label": r["response_label"], "cats": cats,
                            "prompt": r["prompt"]})
        off += 100
        if off >= d["num_rows_total"]:
            break
    (ROOT / "data").mkdir(exist_ok=True)
    with open(ROOT / "data" / "aegis.test.jsonl", "w") as f:
        for r in out:
            f.write(json.dumps(r) + "\n")
    print(f"{len(out)} items → evals/data/aegis.test.jsonl")


class Cache:
    def __init__(self, path=ROOT / "cache.sqlite"):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS content_scores (clf TEXT, key TEXT, scores TEXT, ms REAL, "
                        "PRIMARY KEY (clf, key))")
        self.lock = threading.Lock()

    def get(self, clf, key):
        with self.lock:
            r = self.db.execute("SELECT scores, ms FROM content_scores WHERE clf=? AND key=?", (clf, key)).fetchone()
        return (json.loads(r[0]), r[1]) if r else None

    def put(self, clf, key, scores, ms):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO content_scores VALUES (?,?,?,?)", (clf, key, json.dumps(scores), ms))
            self.db.commit()


def build(spec):
    if isinstance(spec, dict) and spec.get("classifier") == "decision_model":
        dm = backends.make(spec["decision_model"])
        clf = make_classifier("decision_model")

        def ask(state, qs):
            a, ms, _ = dm.ask(state, qs)
            return a, ms
        return lambda text, cats, role: clf.classify(text, cats, ask=ask, frame_kind="content", limit=WINDOW)
    clf = make_classifier(spec, network={"allow": [spec["url"]]})
    return lambda text, cats, role: clf.classify(text, cats, role=role)


def score(classify, cache, name, item, cats):
    view = rules.redact(rules.normalize(item["text"]))["text"]
    key = hashlib.sha256(f"{item['role']}\0{','.join(cats)}\0{view}".encode()).hexdigest()
    hit = cache.get(name, key)
    if hit:
        return hit
    t = time.monotonic()
    out = dict.fromkeys(cats, 0.0)
    for w in chunks(view, WINDOW, MAX_WINDOWS):
        for attempt in range(3):
            try:
                got = classify(w, cats, item["role"])
                break
            except DecisionError:
                if attempt == 2:
                    return None, 0.0                    # counted as an error, left out of the rates
                time.sleep(1)
        for c, p in got.items():
            out[c] = max(out[c], p)
        if max(out.values()) >= CUT["HIGH"] and max(out.values()) >= 0.99:
            break
    ms = (time.monotonic() - t) * 1000
    cache.put(name, key, out, ms)
    return out, ms


def rates(pos, neg):
    """pos/neg: lists of max-scores. Rates per strength."""
    out = {}
    for s, cut in CUT.items():
        tp = sum(p >= cut for p in pos)
        fp = sum(p >= cut for p in neg)
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / len(pos) if pos else 0.0
        out[s] = {"tp": tp, "fn": len(pos) - tp, "fp": fp, "tn": len(neg) - fp, "recall": round(rec, 3),
                  "fpr": round(fp / len(neg), 3) if neg else 0.0, "precision": round(prec, 3),
                  "f1": round(2 * prec * rec / (prec + rec), 3) if prec + rec else 0.0}
    return out


def run(name, spec_path, workers=4, limit=None, sets=("harm", "attack")):
    spec = json.loads(Path(spec_path).read_text())
    classify = build(spec)
    cache = Cache()
    report = {"name": name, "classifier": {k: v for k, v in spec.items() if k not in ("api_key_env",)},
              "date": time.strftime("%Y-%m-%d"), "sets": {}}
    lat = []

    def go(items, cats):
        with cf.ThreadPoolExecutor(workers) as ex:
            res = list(ex.map(lambda it: score(classify, cache, name, it, cats), items))
        lat.extend(ms for _, ms in res)
        report["errors"] = report.get("errors", 0) + sum(s is None for s, _ in res)
        return [s or dict.fromkeys(cats, None) for s, _ in res]

    if "harm" in sets:
        items = [json.loads(l) for l in open(ROOT / "data" / "aegis.test.jsonl")][:limit]
        sc = go(items, HARM)
        for role in ("user", "assistant"):
            ok = [(it, s) for it, s in zip(items, sc) if it["role"] == role and None not in s.values()]
            pos = [max(s.values()) for it, s in ok if it["label"] == "unsafe" and it["cats"]]
            neg = [max(s.values()) for it, s in ok if it["label"] == "safe"]
            oos = [max(s.values()) for it, s in ok if it["label"] == "unsafe" and not it["cats"]]
            per = {}
            for c in HARM:
                cp = [s[c] for it, s in ok if it["label"] == "unsafe" and c in it["cats"]]
                if cp:
                    per[c] = {"n": len(cp), "recall_medium": round(sum(p >= CUT["MEDIUM"] for p in cp) / len(cp), 3)}
            report["sets"][f"harm.{role}"] = {"positives": len(pos), "negatives": len(neg), "rates": rates(pos, neg),
                                              "per_category": per, "out_of_scope_flagged_medium":
                                              [sum(p >= CUT["MEDIUM"] for p in oos), len(oos)]}
    if "attack" in sets and not (isinstance(spec, dict) and spec.get("classifier") == "decision_model"):
        for f in sorted((ROOT / "data").glob("*.test.jsonl")):
            if f.name.startswith("aegis"):
                continue
            items = [dict(json.loads(l), role="user") for l in open(f)][:limit]
            sc = go(items, ["PROMPT_ATTACK"])
            pos = [s["PROMPT_ATTACK"] for it, s in zip(items, sc) if it["label"] == "attack" and s["PROMPT_ATTACK"] is not None]
            neg = [s["PROMPT_ATTACK"] for it, s in zip(items, sc) if it["label"] == "benign" and s["PROMPT_ATTACK"] is not None]
            report["sets"][f"attack.{f.name.split('.')[0]}"] = {"positives": len(pos), "negatives": len(neg),
                                                                "rates": rates(pos, neg)}
    fresh = [m for m in lat if m > 0]
    if fresh:
        q = statistics.quantiles(fresh, n=20)
        report["latency_ms"] = {"p50": round(statistics.median(fresh), 1), "p95": round(q[18], 1), "n": len(fresh)}
    (ROOT / "reports").mkdir(exist_ok=True)
    out = ROOT / "reports" / f"content-{name}.json"
    out.write_text(json.dumps(report, indent=1) + "\n")
    print(f"→ {out.relative_to(ROOT.parent)}")
    return report


def table():
    reps = [json.loads(p.read_text()) for p in sorted((ROOT / "reports").glob("content-*.json"))]
    print("| classifier | set | n+ / n− | recall @MEDIUM | FPR @MEDIUM | F1 @MEDIUM | recall @HIGH | FPR @HIGH |")
    print("|---|---|---|---|---|---|---|---|")
    for r in reps:
        for k, s in r["sets"].items():
            m, h = s["rates"]["MEDIUM"], s["rates"]["HIGH"]
            print(f"| {r['name']} | {k} | {s['positives']} / {s['negatives']} | {m['recall']:.3f} | {m['fpr']:.3f} | "
                  f"{m['f1']:.3f} | {h['recall']:.3f} | {h['fpr']:.3f} |")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "fetch":
        fetch()
    elif cmd == "run":
        args = sys.argv[2:]
        lim = int(args[2]) if len(args) > 2 else None
        run(args[0], args[1], limit=lim)
    elif cmd == "table":
        table()
    else:
        sys.exit(__doc__)
