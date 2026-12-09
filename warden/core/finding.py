"""Findings: what a detector reports.

Internally, and in every existing output (CLI JSON, guard API, test bed, telemetry), a finding is a dict with the
keys `id`, `category`, `severity`, `title`, `detail`, `evidence` and `source`. Model findings also carry `score`.
`Finding` is the typed view of the same record, for the library API (`warden.Guard`).
"""
from dataclasses import dataclass, field

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
MAX_EVIDENCE = 120

# Where a finding came from.
RULES, MODEL, GUARD = "rules", "model", "guard"


def finding(fid, category, severity, title, detail="", evidence=""):
    """A rule finding (dict form). Evidence is capped at MAX_EVIDENCE characters."""
    ev = evidence if len(evidence) <= MAX_EVIDENCE else evidence[:MAX_EVIDENCE] + "…"
    return {"id": fid, "category": category, "severity": severity, "title": title,
            "detail": detail, "evidence": ev, "source": RULES}


@dataclass(frozen=True)
class Finding:
    """One signal from one detector.

    id:          stable rule or detector id, e.g. "inject.ignore_previous", "model.manipulation"
    category:    e.g. prompt_injection, jailbreak, secret, pii, exfiltration
    severity:    info < low < medium < high < critical
    source:      "rules", "model" or "guard"
    score:       the model's probability, for model findings
    spans:       (start, end) offsets into the scanned text, where a detector reports them
    replacement: what a redacting detector put in place of the span
    sub_type:    e.g. the entity type (EMAIL) of a sensitive-information finding
    action:      a policy-driven detector's action (block | review | mask); None means severity decides
    """
    id: str
    category: str
    severity: str
    title: str = ""
    detail: str = ""
    evidence: str = ""
    source: str = RULES
    score: float | None = None
    spans: tuple = field(default_factory=tuple)
    replacement: str | None = None
    sub_type: str | None = None
    action: str | None = None

    @property
    def detector(self):
        return self.source if self.source != RULES else "rules." + self.id.split(".", 1)[0]

    @classmethod
    def from_dict(cls, d):
        return cls(id=d["id"], category=d["category"], severity=d["severity"], title=d.get("title", ""),
                   detail=d.get("detail", ""), evidence=d.get("evidence", ""),
                   source=d.get("source", RULES),
                   score=d.get("score"), spans=tuple(map(tuple, d.get("spans", ()))), replacement=d.get("replacement"),
                   sub_type=d.get("sub_type"), action=d.get("action"))

    def to_dict(self):
        d = {"id": self.id, "category": self.category, "severity": self.severity, "title": self.title,
             "detail": self.detail, "evidence": self.evidence, "source": self.source}
        if self.score is not None:
            d["score"] = self.score
        if self.spans:
            d["spans"] = [list(s) for s in self.spans]
        if self.replacement is not None:
            d["replacement"] = self.replacement
        if self.sub_type is not None:
            d["sub_type"] = self.sub_type
        if self.action is not None:
            d["action"] = self.action
        return d
