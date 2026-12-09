"""The detector interface.

    detect(views, boundary, context) -> list[finding dict]

`views` is a `warden.normalize.views.Views`: the raw text plus its normalized, decoded and de-obfuscated views, so
a detector sees what a model would read, not just the bytes. `boundary` is the boundary name, and `context` a dict
(chars_per_token, session id, …).

Metadata:
    id             stable id, e.g. "rules.injection", "model.questions"
    version        bumped when the detector's behavior changes
    category       what it looks for
    cost_class     "rule" (deterministic, ~ms, free) | "local_model" | "remote"
    deterministic  same input, same output

Deterministic detectors run before redaction and before any model; model detectors run on the redacted text
inside keyed framing (see core/pipeline.py).
"""


class Detector:
    id = "detector"
    version = "1"
    category = ""
    cost_class = "rule"
    deterministic = True

    def detect(self, views, boundary, context):
        raise NotImplementedError

    def meta(self):
        return {"id": self.id, "version": self.version, "category": self.category, "cost_class": self.cost_class,
                "deterministic": self.deterministic}


class RuleFamily(Detector):
    """One rule family from the original rules engine. `family` is the name boundaries list in `rules`."""

    def __init__(self, family, category, fn, version="1"):
        self.family, self.category, self._fn, self.version = family, category, fn, version
        self.id = f"rules.{family}"

    def detect(self, views, boundary=None, context=None):
        return self._fn(views, context or {})
