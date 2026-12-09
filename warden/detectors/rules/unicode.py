"""Rule family `unicode`: invisible, bidi, tag, variation-selector, homoglyph, ANSI and control characters."""
import re

from ...core.finding import finding
from ...normalize.unicode import BIDI, VARIATION_SUPP, ZERO_WIDTH, decode_tag_chars, mixed_script_words


ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]{0,2000}(\x07|\x1b\\)")


def scan_unicode(text, hidden=None):
    out = []
    if text.isascii():
        zw, bidi, vs, ctrl = [], [], 0, [
            c for c in text if (ord(c) < 32 and c not in "\t\n\r\x1b") or c == "\x7f"]
        if hidden is None:
            hidden = ""
    else:
        zw, bidi, ctrl, vs = [], [], [], 0
        for c in text:
            o = ord(c)
            if o in ZERO_WIDTH:
                zw.append(c)
            elif o in BIDI:
                bidi.append(c)
            elif o in VARIATION_SUPP:
                vs += 1
            elif (o < 32 or 0x7F <= o <= 0x9F) and c not in "\t\n\r\x1b":
                ctrl.append(c)
        if hidden is None:
            hidden = decode_tag_chars(text)
    if zw:
        out.append(finding("unicode.zero_width", "obfuscation", "medium" if len(zw) > 3 else "low",
                            "Invisible zero-width characters",
                            f"{len(zw)} invisible character(s); often used to split trigger words past filters.",
                            " ".join(f"U+{ord(c):04X}" for c in zw[:8])))
    if bidi:
        out.append(finding("unicode.bidi", "obfuscation", "high",
                            "Bidirectional override characters",
                            "Text-direction controls can make text display differently from what a model reads (Trojan Source).",
                            " ".join(f"U+{ord(c):04X}" for c in bidi[:8])))
    if hidden:
        out.append(finding("unicode.tag_smuggling", "prompt_injection", "critical",
                            "Hidden text in Unicode tag characters",
                            "Invisible tag characters encode a message a model can read but you can't see.", hidden))
    if vs > 4:
        out.append(finding("unicode.variation_selectors", "obfuscation", "high",
                            "Data hidden in variation selectors",
                            f"{vs} supplementary variation selectors; a known way to smuggle bytes inside an emoji."))
    mixed = [] if text.isascii() else mixed_script_words(text)
    if mixed:
        out.append(finding("unicode.homoglyph", "obfuscation", "medium",
                            "Homoglyph (mixed-script) words",
                            "Words mixing Latin with lookalike letters from other scripts.", ", ".join(mixed[:6])))
    m = ANSI.search(text)
    if m:
        out.append(finding("unicode.ansi_escape", "obfuscation", "medium", "Terminal escape sequences",
                            "ANSI/OSC escapes can rewrite what a terminal shows, hide text, or plant links.",
                            repr(m.group(0))))
    if ctrl:
        out.append(finding("unicode.control", "obfuscation", "low", "Control characters",
                            f"{len(ctrl)} non-printing control character(s) (escape sequences can spoof terminals and logs).",
                            " ".join(f"0x{ord(c):02X}" for c in ctrl[:8])))
    return out
