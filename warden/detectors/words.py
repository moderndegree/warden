"""Word filters: custom words and phrases, plus the managed profanity list.

    "words": {"managed": ["PROFANITY"], "custom": ["project falcon", "competitor x"], "action": "block"}

Matching is whole-word and case-insensitive (as managed guardrails do: "competitor" doesn't match "competitors"),
and runs on every normalized view of the text, so homoglyphs, invisible characters, leetspeak and spaced-out
letters don't hide a listed word. Phrases match across any whitespace. Actions: block | review | detect_only.

The managed list (data/profanity_en.txt) is derived from LDNOOBW's English list, CC BY 4.0; see the file header and
NOTICE for attribution and the changes made.
"""
import re
from importlib import resources

ACTIONS = ("block", "review", "detect_only")
MAX_WORD_CHARS = 100
MAX_WORDS = 10_000
_SEV = {"block": "high", "review": "medium", "detect_only": "low"}
_managed = {}


def managed_list(name):
    if name != "PROFANITY":
        raise ValueError(f"unknown managed word list {name!r} (supported: PROFANITY)")
    if name not in _managed:
        text = resources.files("warden.detectors").joinpath("data/profanity_en.txt").read_text(encoding="utf-8")
        _managed[name] = [w for w in text.split("\n") if w.strip() and not w.startswith("#")]
    return _managed[name]


def _compile(words):
    alts = sorted({re.escape(w.strip().lower()).replace(r"\ ", r"\s+") for w in words if w.strip()}, key=len, reverse=True)
    if not alts:
        return None
    return re.compile(r"(?<![\w])(?:" + "|".join(alts) + r")(?![\w])", re.IGNORECASE)


class WordFilter:
    id, version, category, cost_class, deterministic = "words", "1", "word_filter", "rule", True

    def __init__(self, cfg):
        self.action = cfg.get("action", "block")
        if self.action not in ACTIONS:
            raise ValueError(f"words.action must be one of {ACTIONS}")
        custom = cfg.get("custom") or []
        if len(custom) > MAX_WORDS:
            raise ValueError(f"words.custom has more than {MAX_WORDS} entries")
        for w in custom:
            if not isinstance(w, str) or not w.strip() or len(w) > MAX_WORD_CHARS:
                raise ValueError(f"words.custom entries are 1-{MAX_WORD_CHARS} characters: {w!r}")
        self.lists = [("custom", "Custom word or phrase", _compile(custom))]
        for name in cfg.get("managed") or []:
            self.lists.append((name.lower(), "Profanity", _compile(managed_list(name))))

    def detect(self, views, boundary=None, context=None):
        out = []
        for kind, title, rx in self.lists:
            if rx is None:
                continue
            for label, text in [("", views.text), ("", views.norm)] + [v for v in views.views if v[0]]:
                m = rx.search(text)
                if m:
                    out.append({"id": f"words.{kind}", "category": "word_filter", "sub_type": kind.upper(),
                                "severity": _SEV[self.action], "title": title + label,
                                "detail": "Listed in the policy's word filter.", "evidence": m.group(0),
                                "source": "rules", "action": None if self.action == "detect_only" else self.action})
                    break
        return out
