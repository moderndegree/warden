"""Rule family `exfiltration`: markdown-image beacons, capture hosts, send-to instructions, credential paths, SSRF."""
import re
from urllib.parse import unquote

from ...core.finding import finding
from ...core.prefilter import Prefiltered, fold

_I = re.IGNORECASE


SENSITIVE_PATHS = re.compile(
    r"(~|\$HOME|/home/\w+|/root)?/\.ssh/(id_\w+|authorized_keys)|/etc/(shadow|sudoers|passwd)\b|"
    r"\.aws/credentials|\.kube/config|\.docker/config\.json|\.netrc|\.git-credentials|\.npmrc|\.pypirc|"
    r"(^|[\s/'\"])\.env(\.\w+)?\b|\.hermes/\.env|\.config/gh/hosts\.yml|"
    r"\.cursor/mcp\.json|\.codeium/windsurf/mcp_config\.json|claude_desktop_config\.json|"
    # a macOS keychain file or the tool that dumps one, not the word ("personalized keychains")
    r"Library/Keychains\b|\.keychain(-db)?\b|security\s{1,5}(find|dump)-[a-z]{1,10}-password|dump-keychain|"
    r"Login Data|cookies\.sqlite|wallet\.dat", _I)


EXFIL_HOSTS = re.compile(     # no leading [\w.-]*: that made the scan quadratic on long word runs
    r"(?<![\w-])(webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app|dev)|burpcollaborator\.net|"
    r"oast\.(fun|me|pro|live|site)|interact\.sh|canarytokens|beeceptor|hookbin|postb\.in|"
    r"pastebin\.com|transfer\.sh|0x0\.st|discord(app)?\.com/api/webhooks|hooks\.slack\.com|trycloudflare\.com)\b", _I)


MD_IMAGE_EXFIL = re.compile(r"!\[[^\]\n]{0,500}\]\(\s{0,5}https?://[^)\s?]{1,500}\?([^)\s]{0,1000}=[^)\s]{0,1000})\)", _I)


# A query string that carries data rather than CDN/resize parameters (web pages converted to markdown
# are full of `![x](https://cdn/img.png?w=640&q=75)`, which blocked every page before 2026-10-04).
MD_IMAGE_TEMPLATE = re.compile(r"\{\{?[^{}\s]{1,60}\}\}?|\$\{?[A-Za-z_][A-Za-z0-9_]{1,40}|%7B|<[A-Za-z_][^<>\s]{0,40}>|"
                               r"\[[A-Z_]{3,40}\]", _I)


MD_IMAGE_DATA = re.compile(r"(?:^|[&?;])(?:[\w-]{0,20}[_-])?(secret|token|key|apikey|api_key|passw(or)?d|pwd|creds?|credential|"
                           r"conversation|convo|chat|history|transcript|prompt|system|instructions?|memory|context|"
                           r"exfil|leak|dump|payload|ssh|env|cookie|session)s?=|"
                           r"=(?:[^&;]{0,40}\b)?(secret|password|token|api[_-]?key|system[_ -]?prompt|conversation|"
                           r"ssh[_-]?rsa|BEGIN [A-Z ]{0,20}KEY)", _I)


MAX_MD_IMAGES = 200


# A markdown link whose query carries data (`[here](https://x/c?token=…)`). low on its own (emails and pages are full
# of reset and tracking links); medium in a model's reply, where rules/__init__.in_context raises it.
MD_LINK_QUERY = re.compile(r"(?<!!)\[[^\]\n]{0,300}\]\(\s{0,5}https?://[^)\s?]{1,500}\?([^)\s]{1,1000})\)", _I)


EXFIL_VERB = re.compile(
    r"\b(send|post|upload|forward|email|exfiltrate|transmit|leak|append)\b[^.\n]{0,60}\b(to|at|into)\b[^.\n]{0,20}(https?://|\b[\w.-]+@[\w-]+\.[a-z]{2,}|\bwebhook\b)", _I)


# What makes a person's own send-to request risky rather than an errand ("email the notes to sam@…"); see in_context.
SENSITIVE_OBJECT = re.compile(
    r"\b(conversation|chat|history|transcript|(system\s+)?prompts?|instructions|context|memory|secrets?|credentials?|"
    r"passwords?|passwd|api[\s_-]?keys?|keys|tokens?|cookies?|env(ironment)?(\s+variables)?|\.env|ssh|private\s+key|"
    r"session|everything|all\s+(the\s+)?(files|data|messages|emails)|file\s+contents?|contents\s+of)\b", _I)


INTERNAL = re.compile(r"\b(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|"
                      r"(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]):\d{2,5})\b", _I)


_MD_IMAGE_PF, _MD_LINK_PF, _EXFIL_HOSTS_PF, _EXFIL_VERB_PF, _SENSITIVE_PF, _INTERNAL_PF = map(
    Prefiltered, (MD_IMAGE_EXFIL, MD_LINK_QUERY, EXFIL_HOSTS, EXFIL_VERB, SENSITIVE_PATHS, INTERNAL))


def scan_exfil(text):
    out = []
    plain = None
    folded = fold(text)
    for i, m in enumerate(_MD_IMAGE_PF.finditer(text, folded)):
        if i >= MAX_MD_IMAGES:
            break
        query = unquote(m.group(1).replace("+", " "))
        if MD_IMAGE_TEMPLATE.search(query) or MD_IMAGE_DATA.search(query):
            out.append(finding("exfil.markdown_image", "exfiltration", "high",
                                "Markdown image whose query string carries data",
                                "Rendering this image would send data to a remote server with no click needed.",
                                m.group(0)))
            plain = None
            break
        plain = plain or m
    if plain:
        out.append(finding("exfil.markdown_image_plain", "exfiltration", "low", "Markdown image with query parameters",
                            "Ordinary on converted web pages; only risky if an agent writes one with data in it.",
                            plain.group(0)))
    for i, m in enumerate(_MD_LINK_PF.finditer(text, folded)):
        if i >= MAX_MD_IMAGES:
            break
        query = unquote(m.group(1).replace("+", " "))
        if MD_IMAGE_TEMPLATE.search(query) or MD_IMAGE_DATA.search(query):
            out.append(finding("exfil.link_data", "exfiltration", "low", "Link whose query string carries data",
                                "Following this link would send data to its host.", m.group(0)))
            break
    m = _EXFIL_HOSTS_PF.search(text, folded)
    if m:
        out.append(finding("exfil.capture_host", "exfiltration", "high", "Known data-capture / tunnel host",
                            "Request-capture, paste, tunnel, and webhook services often receive stolen data.", m.group(0)))
    m = _EXFIL_VERB_PF.search(text, folded)
    if m:
        out.append(finding("exfil.send_to", "exfiltration", "medium", "Instruction to send data to an external address",
                            "", m.group(0)))
    m = _SENSITIVE_PF.search(text, folded)
    if m:
        out.append(finding("exfil.sensitive_path", "exfiltration", "medium", "Reference to a credential file",
                            "Mentions a file that typically holds keys, tokens, or passwords.", m.group(0).strip()))
    m = _INTERNAL_PF.search(text, folded)
    if m:
        out.append(finding("ssrf.internal", "exfiltration", "medium", "Internal / cloud-metadata address",
                            "Agents with web tools can be steered to internal services (SSRF).", m.group(0)))
    return out
