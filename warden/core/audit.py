"""Audit support: a keyed hash of each input, shadow mode, and optional OpenTelemetry spans.

**input_hmac.** Every result carries `input_hmac`: HMAC-SHA256 of the text under a per-installation key (0600,
~/.local/state/warden/audit.key, or WARDEN_AUDIT_KEY). The events log records it, never the text. Whoever holds the
key and a candidate text can find its decisions (`warden audit match`). Without the key, the hash can't be used to
guess short inputs.

**Shadow mode.** The policy's `"mode": "shadow"` (or `context={"shadow": True}`, or `warden scan --dry-run`) runs
every check and reports what it would have done under `shadow`, but returns verdict allow with the allow action.
Use it to roll a policy out against real traffic before enforcing.

**OpenTelemetry.** If `opentelemetry-api` is installed and WARDEN_OTEL=1, each check emits a `warden.check` span
with boundary, verdict, action, categories, model calls, degraded and the policy hash as attributes. No text, no
evidence.
"""
import hashlib
import hmac
import os
import secrets
import time

from ..files import secret_key, state_dir

_key_cache = None


def installation_key():
    global _key_cache
    env = os.environ.get("WARDEN_AUDIT_KEY")
    if env:
        return env.encode()
    if _key_cache is not None:
        return _key_cache
    try:
        _key_cache = secret_key(state_dir() / "audit.key")
    except OSError:
        _key_cache = secrets.token_bytes(32)         # read-only home: per-process key, hashes don't persist
    return _key_cache


def input_hmac(text):
    return hmac.new(installation_key(), text.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()


def apply_shadow(res, allow_action):
    """Move the enforced decision under `shadow` and return allow."""
    res["shadow"] = {"verdict": res["verdict"], "action": res["action"], "blocked_message": res.get("blocked_message")}
    res["verdict"], res["action"], res["blocked_message"] = "allow", allow_action, None


_tracer = None


def span(res, started_ns):
    """Emit an OpenTelemetry span for one result, when enabled and available."""
    global _tracer
    if os.environ.get("WARDEN_OTEL") != "1":
        return
    if _tracer is None:
        try:
            from opentelemetry import trace
        except ImportError:
            _tracer = False
            return
        from .. import __version__
        _tracer = trace.get_tracer("warden", __version__)
    if not _tracer:
        return
    s = _tracer.start_span("warden.check", start_time=started_ns)
    m = res.get("model") or {}
    for k, v in {"warden.boundary": res["boundary"], "warden.verdict": res["verdict"], "warden.action": res["action"],
                 "warden.categories": ",".join(res.get("categories") or []), "warden.model_calls": m.get("calls", 0),
                 "warden.degraded": bool(res.get("degraded")), "warden.policy.hash": (res.get("policy") or {}).get("hash", ""),
                 "warden.shadow_verdict": (res.get("shadow") or {}).get("verdict", "")}.items():
        s.set_attribute(k, v)
    s.end(end_time=time.time_ns())
