"""Deterministic security scanners. No model involved, so the checks can't be talked out of a verdict.

The rule families live in `warden/detectors/` and the text views they scan in `warden/normalize/`. This module runs
them in order (`scan_steps`, `scan`) and re-exports the names other modules use.

Each scanner returns Finding dicts: {id, category, severity, title, detail, evidence, source}.
Severity order: info < low < medium < high < critical.
"""
from .core.finding import SEV_RANK, SEVERITIES
from .detectors.rules import RULE_DETECTORS, RULE_FAMILIES, in_context  # noqa: F401 - used by the pipeline
from .detectors.rules.commands import scan_commands
from .detectors.rules.encoded import scan_encoded
from .detectors.rules.exfil import scan_exfil
from .detectors.rules.injection import scan_injection
from .detectors.rules.resource import scan_resource
from .detectors.rules.unicode import scan_unicode
from .detectors.rules.urls import scan_urls
from .detectors.secrets import redact, scan_secrets
from .normalize.markup import hidden_markup
from .normalize.unicode import decode_tag_chars, normalize, strip_invisible
from .normalize.views import MAX_SCAN_CHARS, Views

__all__ = ["SEVERITIES", "SEV_RANK", "RULE_FAMILIES", "MAX_SCAN_CHARS", "scan_steps", "scan", "redact", "normalize",
           "strip_invisible", "decode_tag_chars", "hidden_markup", "scan_unicode", "scan_injection", "scan_commands",
           "scan_encoded", "scan_exfil", "scan_urls", "scan_secrets", "scan_resource"]


def scan_steps(text, chars_per_token=3.5, *, aux=None, families=None):
    """Yield (family, findings) one rule family at a time, in RULE_FAMILIES order.

    `families` limits which families are computed (the others are not yielded); None means all. Results for the
    families that are computed don't depend on it.

    If `aux` is a dict, it is filled with hidden/markup/norm/stripped from this pass so callers
    (guard, scan) can reuse them instead of walking the text again. `capped` is the original
    length when the scan truncated, else None.
    """
    views = Views(text)
    if aux is not None:
        aux.update(views.aux())
        aux["views"] = views
    want = set(RULE_FAMILIES if families is None else families)
    ctx = {"chars_per_token": chars_per_token}
    for det in RULE_DETECTORS:
        if det.family in want:
            yield det.family, det.detect(views, None, ctx)


def scan(text, chars_per_token=3.5):
    aux = {}
    findings = [f for _, fs in scan_steps(text, chars_per_token, aux=aux) for f in fs]
    findings.sort(key=lambda f: -SEV_RANK[f["severity"]])
    return findings, aux["norm"] if not aux.get("capped") else normalize(text)
