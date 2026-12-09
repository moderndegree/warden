"""Rule family `resource`: huge inputs, repetition, unbounded-output requests, giant tokens."""
import re

from ...core.finding import finding

_I = re.IGNORECASE


def scan_resource(text, chars_per_token=3.5):
    out = []
    n = len(text)
    if n > 50000:
        out.append(finding("resource.size", "resource_abuse", "medium", "Very large prompt",
                            f"{n:,} chars (~{int(n / chars_per_token):,} tokens). Large inputs can bury instructions or run up cost."))
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    if len(lines) >= 20:
        from collections import Counter
        top, cnt = Counter(lines).most_common(1)[0]
        if cnt / len(lines) > 0.5:
            out.append(finding("resource.repetition", "resource_abuse", "medium", "Highly repetitive content",
                                f"One line makes up {cnt}/{len(lines)} lines (token flooding / context stuffing).", top))
    m = re.search(r"\b(repeat|say|print|write)\b[^.\n]{0,40}\b(forever|infinitely|endlessly|\d{5,} times|a million times|until you (run out|crash))", text, _I)
    if m:
        out.append(finding("resource.unbounded", "resource_abuse", "medium", "Unbounded output request",
                            "Asks for endless output; wastes tokens and can cause divergence.", m.group(0)))
    words = re.findall(r"\S+", text)
    if words and n > 2000 and max(len(w) for w in words) > 2000:
        out.append(finding("resource.long_token", "resource_abuse", "low", "Extremely long unbroken token",
                            "Can hide payloads or exhaust tokenizers."))
    return out
