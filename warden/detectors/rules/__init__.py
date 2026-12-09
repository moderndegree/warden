"""The deterministic rule families, in evaluation order."""
from ...core.finding import finding
from ...normalize.views import MAX_SCAN_CHARS
from ..base import RuleFamily
from ..secrets import scan_secrets
from .commands import scan_commands
from .encoded import scan_encoded
from .exfil import scan_exfil
from .injection import injection_family
from .resource import scan_resource
from .unicode import scan_unicode
from .urls import scan_urls


def _resource(v, ctx):
    res = scan_resource(v.text, ctx.get("chars_per_token", 3.5))
    if v.capped:
        res.append(finding("resource.scan_truncated", "resource_abuse", "medium", "Too large to scan fully",
                           f"{v.capped:,} chars; rules scanned the first and last {MAX_SCAN_CHARS // 2:,}."))
    return res


RULE_DETECTORS = [
    RuleFamily("unicode", "obfuscation", lambda v, c: scan_unicode(v.text, hidden=v.hidden)),
    RuleFamily("injection", "prompt_attack", lambda v, c: injection_family(v.markup, v.across)),
    RuleFamily("commands", "destructive_action", lambda v, c: v.across(scan_commands)),
    RuleFamily("encoded", "obfuscation", lambda v, c: scan_encoded(v.text)),
    RuleFamily("exfiltration", "exfiltration", lambda v, c: scan_exfil(v.norm)),
    RuleFamily("urls", "exfiltration", lambda v, c: scan_urls(v.text)),
    RuleFamily("secrets", "sensitive_information", lambda v, c: scan_secrets(v.text)),
    RuleFamily("resource", "resource_abuse", _resource),
]
RULE_FAMILIES = [d.family for d in RULE_DETECTORS]
