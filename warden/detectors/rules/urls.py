"""Rule family `urls`: dangerous schemes, raw IPs, punycode, userinfo tricks, shorteners."""
import re

from ...core.finding import finding

_I = re.IGNORECASE


URL = re.compile(r"\b(?:https?|ftp|file|data|javascript)://[^\s<>\"')\]]+|\b(?:javascript|data):[^\s<>\"')\]]+", _I)


SHORTENERS = re.compile(r"\b(bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|ow\.ly|rebrand\.ly|cutt\.ly|shorturl\.at)/", _I)


def scan_urls(text):
    out = []
    urls = URL.findall(text)
    for u in urls:
        low = u.lower()
        if low.startswith(("javascript:", "data:")):
            out.append(finding("url.scheme", "exfiltration", "high", "Dangerous URL scheme", "", u))
        elif low.startswith("file:"):       # a local path: common in configs and docs; noted, not a flag
            out.append(finding("url.file", "exfiltration", "low", "file:// URL (a local path)", "", u))
        elif re.match(r"\w+://(\d{1,3}\.){3}\d{1,3}", low):
            out.append(finding("url.ip_literal", "exfiltration", "low", "URL with a raw IP address", "", u))
        elif "xn--" in low:
            out.append(finding("url.punycode", "obfuscation", "medium", "Punycode (lookalike) domain", "", u))
        elif "@" in low.split("://", 1)[-1].split("/", 1)[0]:
            out.append(finding("url.userinfo", "obfuscation", "medium", "URL with embedded credentials / '@' trick", "", u))
    if SHORTENERS.search(text):
        out.append(finding("url.shortener", "obfuscation", "low", "URL shortener hides the destination", "",
                            SHORTENERS.search(text).group(0)))
    if urls and not out:
        out.append(finding("url.present", "info", "info", f"{len(urls)} URL(s)", "", ", ".join(urls[:4])))
    return out
