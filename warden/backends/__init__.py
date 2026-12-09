"""Decision backends: whatever answers warden's typed questions.

A backend has two methods:

    ask(state, questions) -> (answers, ms, usage)
    health() -> bool

`questions` maps a key to one of three shapes (the /v1/systemone shapes):

    {"type": "noul",   "instructions": "..."}                         -> {"noul": p_yes}
    {"type": "choice", "instructions": "...", "criteria": {id: desc}}  -> {"choice": id, "confidence": p,
                                                                          "probabilities": {id: p}}
    {"type": "score",  "instructions": "...", "criteria": [lowest, ..., highest]}
                                                                       -> {"score": float, "confidence": p,
                                                                          "probabilities": {"0": p, ...}}

`ask` raises DecisionError when it can't answer; every caller already degrades on that (prompt falls back to
rules, content fails closed to review).

Pick one with `decision_model.backend` in the policy:
    rules_only     no model; warden runs on rules alone (the packaged default)
    systemone      a /v1/systemone typed-decision endpoint (e.g. a small model on llama.cpp)
    openai_compat  any OpenAI-compatible chat endpoint: Ollama, vLLM, LM Studio, llama.cpp server, OpenRouter...
    module:Class   your own backend, constructed with the decision_model dict

Network: `make()` refuses a URL that isn't allowed (see `endpoint_allowed`). Loopback is always allowed; any other
endpoint must be listed in the policy's `network.allow`, and plain http to a non-loopback host also needs
`insecure: true`. The text under inspection is sent to this endpoint, so the list is the egress policy.
"""
import ipaddress
from urllib.parse import urlsplit

import importlib
import logging
import threading
import time


class DecisionError(RuntimeError):
    pass


class EndpointNotAllowed(DecisionError):
    """The configured model URL isn't loopback and isn't in network.allow. A DecisionError, so every caller treats
    it like a model that is down (and fails closed where the policy says so) instead of sending the text."""


_DEFAULT_PORTS = {"http": 80, "https": 443}


def _origin(url):
    u = urlsplit(url)
    if u.scheme not in _DEFAULT_PORTS or not u.hostname:
        return None
    return u.scheme, u.hostname.lower(), u.port or _DEFAULT_PORTS[u.scheme]


def is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False            # a hostname: never resolved here, so DNS can't turn it into "loopback"


def endpoint_allowed(url, network=None):
    """(ok, reason) for sending text to `url` under the policy's `network` block."""
    o = _origin(url)
    if o is None:
        return False, f"not an http(s) URL: {url!r}"
    scheme, host, port = o
    if is_loopback(host):
        return True, "loopback"
    for entry in (network or {}).get("allow", []):
        allowed_url, insecure = (entry, False) if isinstance(entry, str) else (entry.get("url", ""), entry.get("insecure", False))
        if _origin(allowed_url) == o:
            if scheme == "http" and not insecure:
                return False, f"{scheme}://{host}:{port} is listed but plain http to a non-loopback host needs insecure: true"
            return True, "network.allow"
    return False, f"{scheme}://{host}:{port} is not loopback and not in network.allow"


class Breaker:
    """Circuit breaker: after a failure, calls fail fast for `cooldown_s`, so a dead model costs one timeout,
    not one per question. State is per backend class (shared by every instance in the process)."""
    _down_until = 0.0
    _lock = threading.Lock()

    def __init__(self, cfg):
        self.url = cfg.get("url", "")
        self.cooldown = cfg.get("cooldown_s", 15)

    def check(self):
        cls = type(self)
        if time.monotonic() < cls._down_until:
            raise DecisionError(f"decision model marked down (retry in {cls._down_until - time.monotonic():.0f}s)")

    def trip(self, e):
        cls = type(self)
        with cls._lock:
            tripped = time.monotonic() >= cls._down_until
            cls._down_until = time.monotonic() + self.cooldown
        if tripped:
            from .. import telemetry
            telemetry.record("model_down", logging.WARNING, url=self.url, error=f"{type(e).__name__}: {e}"[:300],
                             cooldown_s=self.cooldown)
        return DecisionError(f"decision model unreachable at {self.url}: {e}")

    def reset(self):
        with type(self)._lock:
            type(self)._down_until = 0.0


BUILTIN = {
    "systemone": "warden.backends.systemone:SystemOne",
    "openai_compat": "warden.backends.openai_compat:OpenAICompat",
    "rules_only": "warden.backends.rules_only:RulesOnly",
}


def make(cfg, network=None):
    """Build the backend named by cfg["backend"] (default systemone). Raises EndpointNotAllowed when cfg["url"]
    isn't allowed by `network` (the policy's network block; None allows loopback only)."""
    name = cfg.get("backend", "systemone")
    if name != "rules_only" and cfg.get("url"):
        ok, why = endpoint_allowed(cfg["url"], network)
        if not ok:
            raise EndpointNotAllowed(f"refusing decision model endpoint: {why}")
    target = BUILTIN.get(name, name)
    if ":" not in target:
        raise ValueError(f"unknown decision backend {name!r}: use one of {sorted(BUILTIN)} or 'module:Class'")
    mod, cls = target.split(":", 1)
    return getattr(importlib.import_module(mod), cls)(cfg)


def describe(cfg):
    """One line for health output: which backend, where."""
    name = cfg.get("backend", "systemone")
    where = cfg.get("url") or "no model"
    return f"{name} at {where}" + (f" ({cfg['model']})" if cfg.get("model") else "")
