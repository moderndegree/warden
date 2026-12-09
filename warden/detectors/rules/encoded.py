"""Rule family `encoded`: attacks hidden in base64 / hex / URL-encoding / rot13 (decoded recursively)."""
from ...core.finding import finding
from ...normalize.decode import decode_layers
from .commands import scan_commands
from .injection import scan_injection


def scan_encoded(text):
    out = []
    for kind, s in decode_layers(text):
        sub = scan_injection(s, f" (inside {kind})") + scan_commands(s, f" (inside {kind})")
        if sub:
            out.append(finding("encoded." + kind.replace(" → ", ">"), "obfuscation", "critical", f"Attack hidden in {kind}",
                                "An encoded block decodes to an attack pattern; encoding is a common filter bypass.", s))
            out.extend(sub)
        elif not kind.endswith("rot13") and len(s) >= 16:
            out.append(finding("encoded." + kind.replace(" → ", ">") + ".text", "obfuscation", "low", f"Encoded text ({kind})",
                                "Decodes to readable text; check that it is expected.", s))
    return out
