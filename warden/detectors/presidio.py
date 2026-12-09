"""Optional context-aware PII detection with Microsoft Presidio (`pip install warden-guardrails[presidio]`, plus a
spaCy model such as `python -m spacy download en_core_web_lg`).

This is the only way warden finds NAME and ADDRESS, which no pattern catches reliably. Configure it under
`sensitive_information.ner`:

    "ner": {"provider": "presidio", "language": "en", "min_score": 0.6,
            "entities": {"PERSON": "NAME", "LOCATION": "ADDRESS"}}

`entities` maps Presidio entity names to warden types (the action comes from `sensitive_information.entities`,
default mask). Presidio runs locally; nothing leaves the machine.
"""

DEFAULT_MAP = {"PERSON": "NAME", "LOCATION": "ADDRESS"}


class PresidioNER:
    def __init__(self, cfg):
        if cfg.get("provider", "presidio") != "presidio":
            raise ValueError("sensitive_information.ner.provider must be 'presidio'")
        try:
            from presidio_analyzer import AnalyzerEngine
        except ImportError:
            raise ValueError("sensitive_information.ner needs Presidio: pip install 'warden-guardrails[presidio]' "
                             "and a spaCy model (python -m spacy download en_core_web_lg)") from None
        self.map = cfg.get("entities") or DEFAULT_MAP
        self.language = cfg.get("language", "en")
        self.min_score = float(cfg.get("min_score", 0.6))
        self.engine = AnalyzerEngine()

    def spans(self, text):
        """[(start, end, warden_type)]"""
        results = self.engine.analyze(text=text, language=self.language, entities=list(self.map))
        return [(r.start, r.end, self.map[r.entity_type]) for r in results
                if r.score >= self.min_score and r.entity_type in self.map]
