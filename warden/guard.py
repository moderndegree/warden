"""The guard: inspect text at a boundary and say what to do with it.

    inspect(text, boundary="prompt" | "content" | "outbound" | "output", context=None) -> result dict

This module is the stable entry point used by the CLI, the guard API, the test bed and integrations. The work is
done by `warden.core.pipeline` (evaluation order, detectors, aggregation); `inspect` adds a small result cache.
`guard_events` yields one event per step for the test bed's live view.

`model` is an explicit backend object (tests and evals pass one); otherwise the policy's `decision_model` is used.
"""
import hashlib
import threading
from collections import OrderedDict

from . import config, telemetry
from .core.aggregator import aggregate
from .core.pipeline import BOUNDARIES, events
from .core.policy import BOUNDARY_ALIASES, Policy
from .detectors.model import question_finding

__all__ = ["BOUNDARIES", "inspect", "guard_events", "verdict", "security_finding"]
_cache, _cache_lock = OrderedDict(), threading.Lock()


def security_finding(cfg, qid, p, medium_floor=0.0):
    """One model question's score as a finding (kept for evals; see detectors/model.py)."""
    return question_finding(cfg, qid, p, medium_floor)


def verdict(findings, model_only_can_block=None):
    """block: high-confidence attack. review: suspicious. allow: no signal (not the same as safe)."""
    return aggregate(findings, model_only_can_block)


def guard_events(text, boundary="prompt", cfg=None, model=None, use_model=True, always_model=False, context=None):
    return events(text, boundary, cfg, model, use_model, always_model, context)


def inspect(text, boundary="prompt", cfg=None, model=None, use_model=True, always_model=False, context=None):
    """Run the guard and return the result. Identical calls (text, boundary, config) hit an in-process cache."""
    boundary = BOUNDARY_ALIASES.get(boundary, boundary)
    explicit = cfg is not None or model is not None or context is not None
    key = hit = None
    if not explicit:
        key = (boundary, use_model, hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest(),
               config.mtime("guard.json"))
        with _cache_lock:
            hit = _cache.get(key)
            if hit:
                _cache.move_to_end(key)
        if hit:
            res = {**hit, "cached": True}
            telemetry.guard_event(res, len(text), ms=0.0)
            return res
    res = None
    for ev in events(text, boundary, cfg, model, use_model, always_model, context):
        if ev["type"] == "result":
            res = ev["result"]
    if key and not res["degraded"]:
        size = (cfg.cfg if isinstance(cfg, Policy) else cfg or config.load("guard.json")).get("cache_size", 256)
        with _cache_lock:
            _cache[key] = res
            while len(_cache) > size:
                _cache.popitem(last=False)
    return res
