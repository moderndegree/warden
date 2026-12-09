"""Personal data patterns (part of the `secrets` rule family): SSN, email, phone, IBAN, Luhn-checked cards."""
import re

from ..core.prefilter import Prefiltered

_I = re.IGNORECASE


PII_RULES = [
    ("pii.ssn", "US Social Security number", "high", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    ("pii.email", "Email address", "low",
     re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){0,8}\.[a-z]{2,24}\b", _I)),
    ("pii.phone", "Phone number", "low", re.compile(r"(?<![\d-])(\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?![\d-])")),
    ("pii.iban", "IBAN", "high", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}([A-Z0-9]?){0,16}\b")),
]


CARD = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")


def luhn(digits):
    total, alt = 0, False
    for d in reversed(digits):
        n = int(d)
        if alt:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
        alt = not alt
    return total % 10 == 0


_PII_PF = [Prefiltered(r[3]) for r in PII_RULES]
