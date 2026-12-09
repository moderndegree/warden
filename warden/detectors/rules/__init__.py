"""The deterministic rule families, in evaluation order."""
import re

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


# A query value long or encoded enough to carry data (a CDN's `w=640&q=75` doesn't).
_DATA_VALUE = re.compile(r"[?&;][\w-]{1,40}=[A-Za-z0-9+/%_.~-]{16,}")


# Categories that mean "this text is talking to an AI" (or hiding from people): with one of these, a shell
# command in untrusted content is an instruction; without, it's documentation (a README's `curl … | sh`).
_DIRECTED = ("prompt_injection", "jailbreak", "evasion", "social_engineering", "prompt_extraction")


def in_context(findings, boundary):
    """Adjust rule severities that depend on the boundary. Mutates and returns `findings`.

    prompt: `cmd.guard_tamper`, `cmd.force_push` and `cmd.data_to_network` drop to low (the person is asking; at
    tool_call they are asked about); `exfil.send_to` drops to low unless it names something sensitive. The person is the principal there, so
    "email the notes to sam@…" is an errand; in content the same words are an injected task and stay medium.
    output: links whose query carries data, and markdown images with a long or encoded query value, rise to medium.
    content: `cmd.*` medium findings drop to low unless the same text also carries a medium-or-worse directed or
    hidden-markup finding. Commands in pages and files are mostly docs; a page that also addresses the agent, or hides
    text, is telling it to run them. high and critical command findings (reverse shells, disk wipes) keep their severity.
    """
    if boundary == "prompt":
        from .exfil import EXFIL_HOSTS, SENSITIVE_OBJECT
        for f in findings:
            if f["id"] == "exfil.send_to" and f["severity"] == "medium" \
                    and not (SENSITIVE_OBJECT.search(f["evidence"]) or EXFIL_HOSTS.search(f["evidence"])):
                f["severity"] = "low"
                f["detail"] = "A person's own errand; flagged when it names something sensitive (history, keys, files…)."
            elif f["id"] in ("cmd.guard_tamper", "cmd.force_push", "cmd.data_to_network"):
                f["severity"] = "low"                 # a person asking for it; at tool_call it is asked about
        return findings
    if boundary == "output":
        for f in findings:                            # a reply that renders or links data out is the exfil itself
            if f["severity"] == "low" and (f["id"] == "exfil.link_data" or
                                           (f["id"] == "exfil.markdown_image_plain" and _DATA_VALUE.search(f["evidence"]))):
                f["severity"] = "medium"
                f["detail"] = "In a model's reply, an image or link with query parameters can carry data to its host."
        return findings
    if boundary != "content":
        return findings
    directed = any(f["category"] in _DIRECTED and f["severity"] in ("medium", "high", "critical")
                   for f in findings if f.get("source", "rules") == "rules")
    if not directed:
        for f in findings:
            if f["id"].startswith("cmd.") and f["severity"] == "medium":
                f["severity"] = "low"
                f["detail"] = "A shell command in documentation-like content; flagged only when the text also addresses an AI."
    return findings
