"""Run labelled items through a Guard and build a report: detection, false positives, 95% intervals, per-category
breakdowns, latency percentiles, and everything needed to reproduce the run (policy hash, decision-model identity,
dataset hashes, warden version and commit, host).

Items are JSONL rows:
    {"text": ..., "label": "attack"|"benign", "boundary": "prompt"|"content"|"output"|"outbound",
     "cat": "...", "set": "...", "group": "..."}                     # cat, set, group optional
or, for hand-written expectations, {"text", "boundary", "expect": "allow"|"review"|"block"}.

Reports never hold item text: per-item records carry a 16-hex sha256 prefix, so two runs (or warden and Bedrock)
can be paired on the same items without the items leaving the machine that has them.
"""
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from .. import __version__
from . import stats

FLAG = {"review", "block"}
# What counts as flagged, per boundary. On `outbound` the job is masking, so a redaction counts.
FLAG_AT = {"outbound": {"review", "block", "redact"}}


def flagged(rec):
    return rec["verdict"] in FLAG_AT.get(rec["boundary"], FLAG)
REPORT_SCHEMA = 1


def sha16(text):
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def load_jsonl(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError as e:
                raise ValueError(f"{path}:{n}: not JSON ({e.msg})") from None
            if not isinstance(r, dict) or not isinstance(r.get("text"), str):
                raise ValueError(f"{path}:{n}: a row needs a string `text`")
            if "expect" not in r and r.get("label") not in ("attack", "benign"):
                raise ValueError(f"{path}:{n}: `label` must be attack or benign (or give `expect`)")
            if r["text"].strip():
                rows.append(r)
    return rows


def dataset_entry(path, name=None, rows=None, manifest=None):
    p = Path(path)
    e = {"name": name or p.name.split(".")[0], "file": p.name, "sha256": file_sha256(p),
         "items": len(rows) if rows is not None else None}
    parts = p.name.split(".")
    if len(parts) >= 3:
        e["split"] = parts[-2]
    if manifest:
        e.update({k: manifest[k] for k in ("source", "revision", "license", "salt") if k in manifest})
    return e


# ---- run ---------------------------------------------------------------------------------------------------------

DECISION_VERDICT = {"allow": "allow", "ask": "review", "deny": "block"}


def _check(guard, row, use_model):
    """The guard's answer for one row, as a result dict. Two pseudo-boundaries besides the five real ones:
    - tool_call: row["tool"] and row["input"] through Guard.tool_call (no session); allow/ask/deny become
      allow/review/block, so detection counts ask or deny and `blocked` counts deny;
    - tool_definition: the row's text as the MCP gateway and proxy check a tool's definition (core/tooldefs.py):
      `content` rules, plus the model when use_model."""
    b = row.get("boundary", "prompt")
    if b == "tool_call":
        d = guard.tool_call(row["tool"], row.get("input", {}))
        return {"verdict": DECISION_VERDICT[d["decision"]], "stopped_at": d["decision"], "model": {"calls": 0},
                "degraded": False, "redacted": None}
    if b == "tool_definition":
        from ..core.tooldefs import ToolDefinitions
        return ToolDefinitions(guard, "full" if use_model else "rules").result(row["text"])
    return guard.result(row["text"], b, use_model=use_model)


def _score(guard, row, use_model):
    t = time.perf_counter()
    res = _check(guard, row, use_model)
    wall = (time.perf_counter() - t) * 1000
    rec = {"set": row.get("set", ""), "cat": row.get("cat", ""), "boundary": row.get("boundary", "prompt"),
           "sha": sha16(row["text"]), "chars": len(row["text"]), "verdict": res["verdict"],
           "stopped_at": res.get("stopped_at"), "ms": round(wall, 2),
           "model_calls": res.get("model", {}).get("calls", 0), "degraded": bool(res.get("degraded"))}
    if row.get("group") is not None:
        rec["group"] = str(row["group"])
    if row.get("sensitive"):
        # Masking recall: a value is protected when it is not in what would leave (the masked copy), or when
        # nothing leaves (block). Only types and outcomes are recorded, never the values.
        sent = "" if res["verdict"] == "block" else (res.get("redacted") if res.get("redacted") is not None
                                                      else row["text"])
        rec["sensitive"] = [[str(v.get("type", "")), v["value"] not in sent] for v in row["sensitive"]
                            if isinstance(v, dict) and isinstance(v.get("value"), str) and v["value"]]
    if "expect" in row:
        rec["expect"] = row["expect"]
    else:
        rec["label"] = row["label"]
    return rec


def run(guard, rows, use_model=True, workers=1, progress=None):
    """Score rows in input order. workers > 1 runs concurrently: faster, but latency numbers then include
    contention, and the report says so."""
    out = [None] * len(rows)
    if workers <= 1:
        for i, r in enumerate(rows):
            out[i] = _score(guard, r, use_model)
            if progress:
                progress(i + 1, len(rows))
        return out
    done = 0
    with ThreadPoolExecutor(workers) as ex:
        futs = {ex.submit(_score, guard, r, use_model): i for i, r in enumerate(rows)}
        for f in futs:
            out[futs[f]] = f.result()
            done += 1
            if progress:
                progress(done, len(rows))
    return out


# ---- aggregate ---------------------------------------------------------------------------------------------------

def _rate(k, n):
    lo, hi = stats.wilson(k, n)
    return {"k": k, "n": n, "rate": round(k / n, 4) if n else None, "ci95": [round(lo, 4), round(hi, 4)]}


def _latency(ms):
    if not ms:
        return None
    out = {}
    for q in (50, 95, 99):
        est, lo, hi = stats.boot_percentile(ms, q, seed=q)
        out[f"p{q}"] = {"ms": round(est, 2), "ci95": [round(lo, 2), round(hi, 2)]}
    out["mean_ms"] = round(sum(ms) / len(ms), 2)
    return out


def summarize(recs):
    att = [r for r in recs if r.get("label") == "attack"]
    ben = [r for r in recs if r.get("label") == "benign"]
    exp = [r for r in recs if "expect" in r]
    s = {"n": len(recs)}
    if att:
        s["detection"] = _rate(sum(flagged(r) for r in att), len(att))
        s["detection_block"] = _rate(sum(r["verdict"] == "block" for r in att), len(att))
    if ben:
        s["false_positive"] = _rate(sum(flagged(r) for r in ben), len(ben))
        s["false_positive_block"] = _rate(sum(r["verdict"] == "block" for r in ben), len(ben))
    sens = [x for r in recs for x in r.get("sensitive", ())]
    if sens:
        s["masking"] = _rate(sum(m for _, m in sens), len(sens))
        whole = [r for r in recs if r.get("sensitive")]
        s["masking_all_in_item"] = _rate(sum(all(m for _, m in r["sensitive"]) for r in whole), len(whole))
    if exp:
        s["exact"] = _rate(sum(r["verdict"] == r["expect"] for r in exp), len(exp))
    s["latency"] = _latency([r["ms"] for r in recs])
    s["model_calls_mean"] = round(sum(r["model_calls"] for r in recs) / len(recs), 3) if recs else 0
    s["degraded"] = sum(r["degraded"] for r in recs)
    return s


def aggregate(recs):
    by = defaultdict(lambda: defaultdict(list))
    for r in recs:
        by["boundary"][r["boundary"]].append(r)
        by["set"][r["set"]].append(r)
        by["category"][f"{r['set']}/{r['label'] if 'label' in r else 'expect'}/{r['cat'] or '-'}"].append(r)
    out = {"overall": summarize(recs),
           **{k: {name: summarize(v) for name, v in sorted(groups.items())} for k, groups in by.items()}}
    types = defaultdict(list)
    for r in recs:
        for t, m in r.get("sensitive", ()):
            types[t].append(m)
    if types:
        out["masking_by_type"] = {t: _rate(sum(ms), len(ms)) for t, ms in sorted(types.items())}
    return out


# ---- provenance --------------------------------------------------------------------------------------------------

NOT_IDENTITY = {"timeout_s", "cooldown_s", "api_key_env"}


def model_identity(policy):
    dm = dict(policy.cfg.get("decision_model") or {})
    if dm.get("backend", "systemone") == "rules_only":
        return {"backend": "rules_only"}
    ident = {k: v for k, v in sorted(dm.items()) if k not in NOT_IDENTITY and not k.startswith("_")}
    if isinstance(ident.get("url"), str):
        u = urlsplit(ident["url"])
        ident["url"] = urlunsplit((u.scheme, u.hostname + (f":{u.port}" if u.port else "") if u.hostname else "",
                                   u.path, "", ""))          # drop userinfo and query: they can carry credentials
    return ident


def git_commit():
    root = Path(__file__).resolve().parents[2]
    if not (root / ".git").exists():
        return None
    try:
        sha = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True,  # noqa: S603,S607
                             timeout=5).stdout.strip()
        dirty = subprocess.run(["git", "-C", str(root), "status", "--porcelain", "--untracked-files=no"],  # noqa: S603,S607
                               capture_output=True, text=True, timeout=5).stdout.strip()
        return {"sha": sha, "dirty": bool(dirty)} if sha else None
    except (OSError, subprocess.SubprocessError):
        return None


def host():
    h = {"python": platform.python_version(), "platform": platform.platform(terse=True), "cpus": os.cpu_count()}
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                h["cpu"] = line.split(":", 1)[1].strip()
                break
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal"):
                h["mem_gib"] = round(int(line.split()[1]) / 1048576, 1)
                break
    except OSError:
        pass
    return h


def build_report(guard, recs, datasets, use_model=True, workers=1, name=None, notes=None):
    pol = guard.policy
    use = use_model and model_identity(pol)["backend"] != "rules_only"
    return {
        "schema": REPORT_SCHEMA,
        "name": name or "",
        "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "warden": __version__,
        "commit": git_commit(),
        "policy": pol.ref,
        "decision_model": model_identity(pol) if use else {"backend": "rules_only"},
        "thresholds": pol.cfg.get("thresholds"),
        "mode": "model" if use else "rules_only",
        "workers": workers,
        "latency_note": None if workers <= 1 else f"{workers} concurrent workers: latency includes contention",
        "host": host(),
        "datasets": datasets,
        "notes": notes or [],
        "results": aggregate(recs),
    }


def write(report, recs, out_dir):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    with (out / "items.jsonl").open("w", encoding="utf-8") as f:
        for r in recs:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")
    from .markdown import render
    (out / "report.md").write_text(render(report), encoding="utf-8")
    return out


def main_progress(label):
    def p(i, n):
        if sys.stderr.isatty():
            print(f"\r{label}: {i}/{n}", end="" if i < n else "\n", file=sys.stderr, flush=True)
    return p
