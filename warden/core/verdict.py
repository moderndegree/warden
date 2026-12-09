"""Verdict: the typed result of one check.

    status   "allow" | "redact" | "review" | "block". allow means no signal: no detector found anything that counts. It does
             not mean the text is safe.
    action   what the policy says to do for this status at this boundary (e.g. proceed / ask / refuse)
"""
from dataclasses import dataclass, field

from .finding import Finding


@dataclass(frozen=True)
class Verdict:
    status: str
    action: str
    boundary: str
    findings: tuple = ()
    categories: tuple = ()
    transformed_text: str | None = None      # the redacted text (outbound), when anything was replaced
    redactions: dict = field(default_factory=dict)
    scores: dict = field(default_factory=dict)
    degraded: bool = False                   # a configured model failed; the verdict rests on the rules alone
    error: str | None = None
    stopped_at: str | None = None            # "rules" when a deterministic block short-circuited the model
    policy: dict = field(default_factory=dict)
    trace: tuple = ()                        # per-step records: gate, status, ms, model calls
    model_calls: int = 0
    ms: float | None = None
    blocked_message: str | None = None       # the boundary's configured message, when blocked

    @property
    def intervened(self):
        """True when the caller has to do something other than pass the text through as is."""
        return self.status != "allow" or bool(self.redactions)

    @property
    def blocked(self):
        return self.status == "block"

    @classmethod
    def from_result(cls, res):
        m = res.get("model") or {}
        return cls(status=res["verdict"], action=res["action"], boundary=res["boundary"],
                   findings=tuple(Finding.from_dict(f) for f in res["findings"]),
                   categories=tuple(res.get("categories") or ()),
                   transformed_text=res["redacted"] if res.get("redactions") else None,
                   redactions=dict(res.get("redactions") or {}), scores=dict(res.get("scores") or {}),
                   degraded=bool(res.get("degraded")), error=res.get("error"), stopped_at=res.get("stopped_at"),
                   policy=dict(res.get("policy") or {}), trace=tuple(res.get("gates") or ()),
                   model_calls=m.get("calls", 0), ms=res.get("ms"), blocked_message=res.get("blocked_message"))

    def to_dict(self):
        return {"status": self.status, "action": self.action, "boundary": self.boundary,
                "intervened": self.intervened, "categories": list(self.categories),
                "findings": [f.to_dict() for f in self.findings], "transformed_text": self.transformed_text,
                "redactions": self.redactions, "scores": self.scores, "degraded": self.degraded, "error": self.error,
                "stopped_at": self.stopped_at, "policy": self.policy, "trace": list(self.trace),
                "model_calls": self.model_calls, "ms": self.ms, "blocked_message": self.blocked_message}
