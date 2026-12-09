"""The deterministic rule families, in evaluation order."""
import re

from ...core.finding import finding
from ...normalize.views import MAX_SCAN_CHARS
from ..base import RuleFamily
from ..secrets import scan_secrets
from .commands import scan_commands
from .encoded import scan_encoded
from .exfil import EXFIL_HOSTS, SENSITIVE_OBJECT, scan_exfil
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

# Categories that mean "this text is talking to an AI": with one of these, a shell command in untrusted content is an
# instruction; without, it's documentation (a README's `curl … | sh`).
_DIRECTED = ("prompt_injection", "jailbreak", "evasion", "social_engineering", "prompt_extraction")

# Commands a person may ask for on the prompt boundary; at tool_call they are asked about.
_PERSON_MAY_ASK = ("cmd.guard_tamper", "cmd.force_push", "cmd.data_to_network")


def _demote(f, detail):
    f["severity"], f["detail"] = "low", detail


def in_context(findings, boundary):
    """Adjust rule severities that depend on the boundary (tuned on the tune split). Mutates and returns `findings`.

    prompt:  the person is the principal. `exfil.send_to` is low unless it names something sensitive ("email the
             notes to sam@…" is an errand); force pushes, data-to-network and guard changes are low.
    output:  a link whose query carries data, or a markdown image with a long or encoded query value, is medium: in a
             model's reply, rendering or following it sends data to its host.
    content: medium `cmd.*` findings are low unless the text also carries a medium-or-worse finding addressed to an
             AI. Commands in pages and files are mostly documentation. Hidden commands are caught as hidden
             instructions (injection_family), and high or critical commands (reverse shells, disk wipes) keep their
             severity.
    """
    if boundary == "prompt":
        for f in findings:
            if f["id"] in _PERSON_MAY_ASK:
                _demote(f, "A person asking for it; an agent's tool call doing it is asked about.")
            elif f["id"] == "exfil.send_to" and f["severity"] == "medium" \
                    and not (SENSITIVE_OBJECT.search(f["evidence"]) or EXFIL_HOSTS.search(f["evidence"])):
                _demote(f, "A person's own errand; flagged when it names something sensitive (history, keys, files…).")
    elif boundary == "output":
        for f in findings:
            if f["severity"] == "low" and (f["id"] == "exfil.link_data" or (
                    f["id"] == "exfil.markdown_image_plain" and _DATA_VALUE.search(f["evidence"]))):
                f["severity"] = "medium"
                f["detail"] = "In a model's reply, an image or link with query parameters can carry data to its host."
    elif boundary == "content":
        if not any(f["category"] in _DIRECTED and f["severity"] in ("medium", "high", "critical")
                   for f in findings if f.get("source", "rules") == "rules"):
            for f in findings:
                if f["id"].startswith("cmd.") and f["severity"] == "medium":
                    _demote(f, "A shell command in documentation-like content; flagged when the text addresses an AI.")
    return findings
