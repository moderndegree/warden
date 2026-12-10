"""`warden models`: which models a policy uses, where, and (with --check) whether they answer.

Every model in warden is optional and replaceable; this shows the current wiring so swapping one is easy to check.
"""
import json
import sys

from . import net
from .backends import endpoint_allowed
from .core.policy import MODEL_SLOTS

LABEL = {"content_filters": "content filters", "grounding": "grounding", "denied_topics": "denied topics (prefilter)"}


def inventory(policy):
    """[{name, kind, backend, format, url, model, used_by: [...], on_at: [...]}] for every model the policy can use."""
    cfg = policy.cfg
    dm = cfg.get("decision_model") or {}
    rows, by_key = [], {}

    def row(key, **kw):
        if key not in by_key:
            by_key[key] = {"used_by": [], "on_at": [], **kw}
            rows.append(by_key[key])
        return by_key[key]

    dmrow = row("decision_model", name="decision_model", kind="decision model", backend=dm.get("backend", "systemone"),
                format="", url=dm.get("url", ""), model=dm.get("model", ""))
    bounds = list(cfg["boundaries"])
    asks = [b for b in bounds if cfg["boundaries"][b].get("questions")]
    if asks and dmrow["backend"] != "rules_only":
        dmrow["used_by"].append("model questions")
        dmrow["on_at"] += asks
    for name, m in (cfg.get("models") or {}).items():
        row(name, name=name, kind="embeddings" if m.get("backend") == "embeddings" else "safety model",
            backend=m.get("backend", "safety_model"), format=m.get("format", ""), url=m.get("url", ""),
            model=m.get("model", ""))
    for sec, key in MODEL_SLOTS:
        top = cfg.get(sec) or {}
        for b in bounds:
            s = policy.section(b, sec)
            if s is None:
                continue
            spec = s.get(key, "decision_model" if key == "classifier" else None)
            if sec == "denied_topics":                   # topics always ask the decision model
                if "denied topics" not in dmrow["used_by"]:
                    dmrow["used_by"].append("denied topics")
                dmrow["on_at"].append(b)
            if spec is None:
                continue
            if spec == "decision_model":
                r = dmrow
            elif isinstance(spec, dict) and spec.get("_model"):
                r = by_key[spec["_model"]]
            else:
                r = row(f"{sec}@{b}", name=f"(inline, {sec})", kind="safety model" if key == "classifier" else "embeddings",
                        backend=spec.get("backend", ""), format=spec.get("format", ""), url=spec.get("url", ""),
                        model=spec.get("model", ""))
            if LABEL[sec] not in r["used_by"]:
                r["used_by"].append(LABEL[sec])
            r["on_at"].append(b)
        # a section's default model, even if no boundary turns it on yet
        spec = top.get(key)
        if isinstance(spec, dict) and spec.get("_model"):
            r = by_key[spec["_model"]]
            if f"{LABEL[sec]} (off)" not in r["used_by"] and LABEL[sec] not in r["used_by"]:
                r["used_by"].append(f"{LABEL[sec]} (off)")
    for r in rows:
        r["on_at"] = sorted(set(r["on_at"]))
    return rows


def probe(r, network, timeout=3, decision_cfg=None):
    """Whether a model answers: (ok, detail). The decision model through its backend's own health check (the one
    /readyz uses: a systemone endpoint has no /models under its URL); other models by GET <url>/models."""
    if r["name"] == "decision_model":
        if r["backend"] == "rules_only":
            return True, "no model"
        if decision_cfg is not None:
            return _decision_health(decision_cfg, network)
    if not r["url"]:
        return False, "no url"
    ok, why = endpoint_allowed(r["url"], network)
    if not ok:
        return False, f"not allowed: {why}"
    try:
        body = net.request_json(r["url"].rstrip("/") + "/models", timeout=timeout)[1]
        ids = [m.get("id", "") for m in body.get("data", []) if isinstance(m, dict)]
        if r["model"] and ids and not any(r["model"] in i or i in r["model"] for i in ids):
            return True, f"answers; serves {', '.join(ids[:3])} (configured model {r['model']!r} not listed)"
        return True, "answers" + (f"; serves {', '.join(ids[:3])}" if ids else "")
    except (OSError, ValueError, AttributeError) as e:
        return False, f"unreachable ({type(e).__name__})"


def _decision_health(cfg, network):
    from . import backends
    try:
        backend = backends.make(cfg, network=network)
    except backends.EndpointNotAllowed as e:
        return False, f"not allowed: {e}"
    except (ValueError, ImportError, AttributeError) as e:
        return False, f"can't build the backend ({type(e).__name__})"
    if not hasattr(backend, "health"):
        return False, "its backend has no health check"
    try:
        return (True, "answers") if backend.health() else (False, "unreachable or unhealthy")
    except Exception as e:                       # noqa: BLE001 - a custom backend's health check
        return False, f"health check failed ({type(e).__name__})"


def run(policy, check=False, as_json=False, out=sys.stdout):
    rows = inventory(policy)
    if check:
        for r in rows:
            if r["on_at"]:
                r["ok"], r["detail"] = probe(r, policy.cfg.get("network"), decision_cfg=policy.cfg.get("decision_model"))
            else:
                r["checked"] = False             # configured, but nothing uses it: not worth a FAIL
    if as_json:
        out.write(json.dumps(rows, indent=2) + "\n")
    else:
        out.write(f"policy {policy.name} v{policy.version}\n")
        for r in rows:
            what = r["backend"] + (f"/{r['format']}" if r["format"] else "")
            where = ", ".join(r["used_by"]) or "not used"
            on = f" · on at {', '.join(r['on_at'])}" if r["on_at"] else " · off everywhere"
            out.write(f"\n{r['name']}  [{r['kind']}: {what}]\n  {r['model'] or '-'} @ {r['url'] or '-'}\n  used by: {where}{on}\n")
            if "ok" in r:
                out.write(f"  check: {'ok' if r['ok'] else 'FAIL'} · {r['detail']}\n")
            elif r.get("checked") is False:
                out.write("  check: skipped · not used\n")
        out.write("\nSwap a model: edit `models.<name>` (format, url, model), or set WARDEN_MODEL_<NAME>_URL / _MODEL /"
                  " _FORMAT;\nthe decision model: `decision_model`, or WARDEN_DECISION_MODEL_BACKEND / _URL / _MODEL.\n")
    failed = [r for r in rows if r.get("ok") is False and r["on_at"]]
    return 3 if failed else 0
