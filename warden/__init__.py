"""warden: a self-hosted guardrails engine for AI agents.

    from warden import Guard
    v = Guard.from_policy("policy.yaml").check(text, "input")      # -> Verdict

    from warden import inspect, redact                               # the result-dict API
"""
__version__ = "0.1.0rc4"

import logging as _logging

_logging.getLogger("warden").addHandler(_logging.NullHandler())


def inspect(text, boundary="prompt", **kw):
    from .guard import inspect as _inspect
    return _inspect(text, boundary, **kw)


def redact(text):
    from .rules import redact as _redact
    return _redact(text)



def __getattr__(name):
    if name == "Guard":
        from .api import Guard
        return Guard
    if name in ("Verdict", "Finding", "Policy", "PolicyError"):
        from .core import finding, policy, verdict
        return {"Verdict": verdict.Verdict, "Finding": finding.Finding, "Policy": policy.Policy,
                "PolicyError": policy.PolicyError}[name]
    raise AttributeError(f"module 'warden' has no attribute {name!r}")
