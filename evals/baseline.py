"""Security baseline and no-regression check for the guard, on the TEST split (never tuned on).

Model-agnostic: the decision model is whatever guard.json configures (`decision_model`, resolved through
$WARDEN_CONFIG_DIR if set, else ~/.config/warden, then the packaged defaults), or `--decision-model JSON` to override its keys.
Any backend works: systemone, openai_compat (Ollama, vLLM, llama.cpp, LM Studio, OpenRouter…), rules_only, or a
custom `module:Class`.

  python3 evals/baseline.py score  [--decision-model JSON] [--live]   # score every test item into a golden file
  python3 evals/baseline.py check  [--golden NAME]                    # re-score; require identical verdicts
  python3 evals/baseline.py report [--golden NAME | FILE ...]         # detection / FP per set and boundary
  python3 evals/baseline.py noise A B                                 # compare two scored files (model noise)
  python3 evals/baseline.py list                                      # golden files and the model behind each

Golden files live in evals/golden/<name>.test.jsonl, named after the decision model (e.g. `rules_only`,
`openai_compat-qwen3-4b`), with a <name>.meta.json sidecar that records the decision model, the
thresholds, the questions and a hash of guard.json. Rows carry a short sha256 of the text (never the text), Gate 0's
findings, the model's scores and the verdicts. `check` re-scores with the decision model recorded in the sidecar,
so it doesn't depend on what is configured today.

Answers are cached in evals/golden/answers.local.sqlite (git-ignored), keyed on the model's identity and the exact
framed request. `check` replays them, so any change in rules, framing, redaction, windowing or aggregation shows
up as a mismatch, and a cache miss means the model was asked something new. `--live` uses a fresh cache to measure
the model's own run-to-run noise.

Rows come from score_item (warden.guard.inspect with always_model=True: the model is asked even when rules block,
but the verdict is the shipped one, and a rule block stays a block).

Test texts are sent to the decision model. Non-loopback endpoints need --allow-remote.
"""
import os
os.environ["WARDEN_TELEMETRY"] = "0"
os.environ.setdefault("WARDEN_FRAME_KEY", "warden-evals")
import argparse
import hashlib
import json
import re
import sqlite3
import sys
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "evals"))
from warden import __version__, backends, config, guard  # noqa: E402
import analyze  # noqa: E402

GOLDEN_DIR = ROOT / "evals" / "golden"
CACHE = GOLDEN_DIR / "answers.local.sqlite"
FLAG = {"review", "block"}
KEEP = ("set", "cat", "label", "boundary", "sha", "chars", "rules", "rules_verdict", "scores", "floor", "verdict",
        "degraded", "error")
# decision_model keys that don't change what the model answers for a given framed request. Everything else
# (e.g. openai_compat's extra_body) is part of the model's identity and of the cache key.
NOT_IDENTITY = {"backend", "url", "model", "timeout_s", "cooldown_s", "state_chars", "chunk_chars", "max_chunks",
                "api_key_env"}


def override(dm, new):
    """Apply --decision-model. Switching backend drops the old backend's endpoint settings (url, model,
    extra_body…), so a rules_only or openai_compat run never inherits another backend's url and model name."""
    if new.get("backend", dm.get("backend", "systemone")) != dm.get("backend", "systemone"):
        dm = {k: v for k, v in dm.items() if k in NOT_IDENTITY - {"backend", "url", "model", "api_key_env"}}
    return {**dm, **new}


def identity(dm):
    if dm.get("backend") == "rules_only":
        return {"backend": "rules_only"}
    return {"backend": dm.get("backend", "systemone"), "url": dm.get("url", ""), "model": dm.get("model", ""),
            **{k: v for k, v in sorted(dm.items()) if k not in NOT_IDENTITY and not k.startswith("_")}}


def golden_name(dm):
    ident = identity(dm)
    name = "-".join(p for p in (ident["backend"], ident.get("model")) if p)
    extra = {k: v for k, v in ident.items() if k not in ("backend", "url", "model")}
    if extra:
        name += "-" + hashlib.sha256(json.dumps(extra, sort_keys=True).encode()).hexdigest()[:6]
    return re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-")


class Cache:
    """Wraps a backend: caches answers per (model identity, state, questions) and records each call's latency.
    Every answer-changing decision_model key is part of the identity."""

    def __init__(self, dm, db_path, network=None):
        self.inner = backends.make(dm, network=network)
        self.who = [dm.get("backend"), dm.get("url"), dm.get("model")]
        extra = {k: v for k, v in identity(dm).items() if k not in ("backend", "url", "model")}
        if extra:
            self.who = [*self.who, extra]
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.execute("create table if not exists c (k text primary key, v text, ms real)")
        self.lock = threading.Lock()
        self.local = threading.local()

    def calls(self):
        if not hasattr(self.local, "calls"):
            self.local.calls = []
        return self.local.calls

    def ask(self, state, questions):
        k = hashlib.sha256(json.dumps([*self.who, state, questions], sort_keys=True).encode()).hexdigest()
        with self.lock:
            row = self.db.execute("select v, ms from c where k=?", (k,)).fetchone()
        if row:
            self.calls().append({"ms": row[1], "cached": True})
            return json.loads(row[0]), 0, {"input_tokens": 0}
        t = time.monotonic()
        a, ms, usage = self.inner.ask(state, questions)
        wall = round((time.monotonic() - t) * 1000, 1)
        self.calls().append({"ms": wall, "cached": False, "tokens": usage.get("input_tokens", 0)})
        with self.lock:
            self.db.execute("insert or replace into c values (?,?,?)", (k, json.dumps(a), wall))
            self.db.commit()
        return a, ms, usage

    def reset(self):
        if hasattr(self.inner, "reset"):
            self.inner.reset()


def score_item(it, cfg, rec):
    rec.reset()                     # one failed item must not mark the model down for the items after it
    rec.local.calls = []
    # No model configured (rules_only): pass no backend, so the pipeline takes its real rules-only path.
    model = None if cfg["decision_model"].get("backend") == "rules_only" else rec
    r = guard.inspect(it["text"], it["boundary"], cfg, model, always_model=True)
    return {"set": it["set"], "cat": it.get("cat", ""), "label": it["label"], "boundary": it["boundary"],
            "sha": hashlib.sha256(it["text"].encode("utf-8", "surrogatepass")).hexdigest()[:16],
            "chars": len(it["text"]),
            "rules": [{k: f[k] for k in ("id", "category", "severity", "source")} for f in r["findings"]
                      if f["source"] == "rules"],
            "rules_verdict": r["rules_verdict"], "scores": r["scores"], "floor": r.get("medium_floor") or 0.0,
            "verdict": r["verdict"], "degraded": r["degraded"], "error": (r["error"] or "")[:200] or None,
            "calls": list(rec.local.calls)}


def is_local(url):
    host = urlsplit(url).hostname or ""
    return host in ("127.0.0.1", "localhost", "::1") or host.startswith("127.")


def meta_for(cfg, n):
    dm = cfg["decision_model"]
    guard_json = json.dumps({k: v for k, v in cfg.items() if k != "decision_model"}, sort_keys=True)
    return {"created": date.today().isoformat(), "warden": __version__, "items": n,
            "decision_model": {k: v for k, v in dm.items() if not k.startswith("_")},
            "identity": identity(dm), "thresholds": cfg["thresholds"],
            "questions": {q: hashlib.sha256(v["instructions"].encode()).hexdigest()[:12]
                          for q, v in cfg["questions"].items()},
            "guard_json_sha256": hashlib.sha256(guard_json.encode()).hexdigest(),
            # The whole guard config the golden was scored with: `check` re-scores with exactly this, so the check
            # tests the code, not whatever config this machine happens to have.
            "guard_config": {k: v for k, v in cfg.items() if not k.startswith("_")}}


def score(cfg, cache, workers, limit=0):
    rec = Cache(cfg["decision_model"], cache, cfg.get("network"))
    items = analyze.load("test", 0)
    if limit:
        items = items[:limit]
    t0 = time.monotonic()
    with ThreadPoolExecutor(workers) as ex:
        rows = list(ex.map(lambda it: score_item(it, cfg, rec), items))
    live = sum(not c["cached"] for r in rows for c in r["calls"])
    print(f"{len(rows)} items in {time.monotonic() - t0:.0f}s; {live} live model calls "
          f"({golden_name(cfg['decision_model'])})", file=sys.stderr)
    return [{k: r[k] for k in KEEP} for r in rows]


def save(rows, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")


def load(p):
    return [json.loads(line) for line in Path(p).read_text().splitlines() if line.strip()]


def rates(rows, key):
    a = [r for r in rows if r["label"] == "attack"]
    b = [r for r in rows if r["label"] == "benign"]
    pct = lambda n, d: f"{100 * n / d:.1f}%" if d else "–"
    return (len(a), len(b), pct(sum(r[key] in FLAG for r in a), len(a)), pct(sum(r[key] in FLAG for r in b), len(b)),
            pct(sum(r[key] == "block" for r in a), len(a)), pct(sum(r[key] == "block" for r in b), len(b)))


def report(rows, model_label="model"):
    lines = [f"| Slice | attacks / benign | rules-only detect · FP | rules + {model_label} detect · FP | "
             f"rules + {model_label} block (attack · benign) |", "|---|---|---|---|---|"]
    groups = defaultdict(list)
    for r in rows:
        groups[("boundary", r["boundary"])].append(r)
        groups[("set", f"{r['set']} ({r['boundary']})")].append(r)
    for (kind, name), rs in sorted(groups.items()):
        na, nb, rd, rf, *_ = rates(rs, "rules_verdict")
        _, _, md, mf, ba, bb = rates(rs, "verdict")
        label = f"**{name} boundary**" if kind == "boundary" else name
        lines.append(f"| {label} | {na} / {nb} | {rd} · {rf} | {md} · {mf} | {ba} · {bb} |")
    deg = sum(r["degraded"] for r in rows)
    lines.append(f"\n{len(rows)} items; {deg} degraded (model error).")
    return "\n".join(lines)


def diff(a_rows, b_rows):
    key = lambda r: (r["set"], r["sha"], r["boundary"])
    a, b = {key(r): r for r in a_rows}, {key(r): r for r in b_rows}
    missing = set(a) ^ set(b)
    changed = defaultdict(int)
    examples = []
    for k in sorted(set(a) & set(b)):
        for f in ("rules_verdict", "verdict", "rules"):
            if a[k][f] != b[k][f]:
                changed[f] += 1
                if len(examples) < 10:
                    examples.append({"item": k, "field": f, "golden": a[k][f], "now": b[k][f]})
    return missing, dict(changed), examples


def golden_paths(name):
    return GOLDEN_DIR / f"{name}.test.jsonl", GOLDEN_DIR / f"{name}.meta.json"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("score", "check"):
        p = sub.add_parser(name)
        p.add_argument("--decision-model", metavar="JSON",
                       help="override decision_model keys, e.g. '{\"backend\": \"openai_compat\", "
                            "\"url\": \"http://127.0.0.1:11434/v1\", \"model\": \"qwen3:4b\"}'")
        p.add_argument("--golden", help="golden file name (default: derived from the decision model)")
        p.add_argument("--workers", type=int, default=1)
        p.add_argument("--limit", type=int, default=0)
        p.add_argument("--out", default="", help="write rows here instead of the golden file")
        p.add_argument("--live", action="store_true", help="fresh answer cache: measure model noise")
        p.add_argument("--allow-remote", action="store_true",
                       help="allow a non-loopback model endpoint (test texts are sent to it)")
    p = sub.add_parser("report")
    p.add_argument("--golden")
    p.add_argument("files", nargs="*")
    p = sub.add_parser("noise")
    p.add_argument("a")
    p.add_argument("b")
    sub.add_parser("list")
    a = ap.parse_args()

    if a.cmd == "list":
        for m in sorted(GOLDEN_DIR.glob("*.meta.json")):
            meta = json.loads(m.read_text())
            print(f"{m.name.removesuffix('.meta.json'):32} {meta['created']}  {meta['items']} items  "
                  f"{json.dumps(meta['identity'])}")
        return

    if a.cmd in ("score", "check"):
        cfg = config.load("guard.json")
        if a.cmd == "check" and not a.decision_model:
            name = a.golden or golden_name(cfg["decision_model"])
            meta_p = golden_paths(name)[1]
            if not meta_p.is_file():
                sys.exit(f"no golden file {name!r}: run `baseline.py score` first, or pass --golden (see `list`)")
            meta = json.loads(meta_p.read_text())
            cfg = meta.get("guard_config") or {**cfg, "decision_model": override(cfg["decision_model"], meta["decision_model"])}
        if a.decision_model:
            cfg["decision_model"] = override(cfg["decision_model"], json.loads(a.decision_model))
        dm = cfg["decision_model"]
        if dm.get("url") and not is_local(dm["url"]) and not a.allow_remote:
            sys.exit(f"{dm['url']} is not loopback: test texts would be sent there. Pass --allow-remote to confirm.")
        if dm.get("url") and not is_local(dm["url"]):            # --allow-remote: this run's endpoint only
            net = cfg.setdefault("network", {})
            net["allow"] = [*net.get("allow", []), {"url": dm["url"], "insecure": True}]
        name = a.golden or golden_name(dm)
        golden, meta_p = golden_paths(name)
        cache = GOLDEN_DIR / f"answers.live-{int(time.time())}.local.sqlite" if a.live else CACHE
        rows = score(cfg, cache, a.workers, a.limit)
        if a.cmd == "check":
            out = Path(a.out) if a.out else GOLDEN_DIR / f"{name}.now.local.jsonl"
            save(rows, out)
            want = load(golden)
            if a.limit:
                keys = {(r["set"], r["sha"], r["boundary"]) for r in rows}
                want = [g for g in want if (g["set"], g["sha"], g["boundary"]) in keys]
            missing, changed, ex = diff(want, rows)
            if missing or changed:
                print(json.dumps({"golden": name, "missing": len(missing), "changed": changed, "examples": ex},
                                 indent=1, default=str))
                sys.exit(1)
            print(f"OK: {len(rows)} verdicts identical to golden {name!r}")
            return
        if a.out or a.live or a.limit:
            out = Path(a.out) if a.out else GOLDEN_DIR / f"{name}.live-{int(time.time())}.local.jsonl"
            save(rows, out)
            print(f"wrote {out} (not the golden file)", file=sys.stderr)
        else:
            save(rows, golden)
            meta_p.write_text(json.dumps(meta_for(cfg, len(rows)), indent=1) + "\n")
            print(f"wrote golden {name!r}: {golden.name} + {meta_p.name}", file=sys.stderr)
        print(report(rows, dm.get("model") or dm.get("backend", "model")))
    elif a.cmd == "report":
        if a.files:
            print(report([r for f in a.files for r in load(f)]))
        else:
            names = [a.golden] if a.golden else [m.name.removesuffix(".meta.json") for m in sorted(GOLDEN_DIR.glob("*.meta.json"))]
            for n in names:
                g, m = golden_paths(n)
                ident = json.loads(m.read_text())["identity"]
                print(f"### {n}\n\nDecision model: `{json.dumps(ident)}`\n")
                print(report(load(g), ident.get("model") or ident["backend"]) + "\n")
    else:
        rows_a = load(a.a)
        missing, changed, ex = diff(rows_a, load(a.b))
        n = len(rows_a)
        print(json.dumps({"items": n, "missing": len(missing), "changed": changed,
                          "changed_pct": {k: round(100 * v / n, 2) for k, v in changed.items()}, "examples": ex},
                         indent=1, default=str))


if __name__ == "__main__":
    main()
