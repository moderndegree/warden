"""Sensitive information: PII and credentials, with a per-entity action, `{TYPE}` masking and custom regexes.

    actions:  block        the verdict is block
              mask         the span is replaced with {TYPE}; the verdict is at least `redact`
              detect_only  a finding, nothing else

Entity types use the Bedrock Guardrails names where one exists (EMAIL, US_SOCIAL_SECURITY_NUMBER,
CREDIT_DEBIT_CARD_NUMBER, …; docs/references.md) and warden names for developer secrets (ANTHROPIC_API_KEY,
GITHUB_TOKEN, …). Patterns that would match ordinary numbers only count next to a context word ("routing number",
"passport", "CVV") or with a checksum (Luhn, mod-97, mod-11, ABA, VIN). NAME and ADDRESS need NER: see the optional
Presidio detector (`sensitive_information.ner`).

Policy (top level; a boundary may override with its own `sensitive_information` object, or turn it off with false):

    "sensitive_information": {
      "entities": {"US_SOCIAL_SECURITY_NUMBER": "block", "EMAIL": "mask", "SECRETS": "mask", "*": "detect_only"},
      "regexes": [{"name": "EMPLOYEE_ID", "pattern": "(?<!\\d)E-\\d{6}(?!\\d)", "action": "mask"}],
      "ner": {"provider": "presidio", "entities": {"PERSON": "NAME"}, "min_score": 0.6}
    }

`SECRETS` and `PII` set every developer-secret or PII type at once; `*` is the fallback. Without a policy entry an
entity uses DEFAULT_ACTIONS: credentials and high-risk identifiers are masked, contact details only detected.
"""
import bisect
import re

from ..core.prefilter import Prefiltered, fold
from .pii import CARD, luhn
from .secret_formats import GLOBAL_ALLOW_REGEXES, GLOBAL_STOPWORDS
from .secret_formats import RULES as GITLEAKS_RULES
from .secrets import SECRET_RULES, _entropy, _mask

_I = re.IGNORECASE
ACTIONS = ("block", "mask", "detect_only")
SEV = {"block": "high", "mask": "medium", "detect_only": "low"}

# warden secret-rule id -> entity type
SECRET_TYPES = {
    "secret.private_key": "PRIVATE_KEY", "secret.aws_key": "AWS_ACCESS_KEY", "secret.anthropic": "ANTHROPIC_API_KEY",
    "secret.openrouter": "OPENROUTER_API_KEY", "secret.openai": "OPENAI_API_KEY", "secret.xai": "XAI_API_KEY",
    "secret.gitlab": "GITLAB_TOKEN", "secret.npm": "NPM_TOKEN", "secret.pypi": "PYPI_TOKEN",
    "secret.sendgrid": "SENDGRID_API_KEY", "secret.discord": "DISCORD_BOT_TOKEN", "secret.telegram": "TELEGRAM_BOT_TOKEN",
    "secret.digitalocean": "DIGITALOCEAN_TOKEN", "secret.tailscale": "TAILSCALE_KEY", "secret.age": "AGE_SECRET_KEY",
    "secret.azure": "AZURE_STORAGE_KEY", "secret.gcp_sa": "GCP_SERVICE_ACCOUNT_KEY",
    "secret.bearer": "AUTHORIZATION_HEADER", "secret.url_credentials": "URL_CREDENTIALS", "secret.env_assign": "ENV_SECRET",
    "secret.github": "GITHUB_TOKEN", "secret.slack": "SLACK_TOKEN", "secret.google": "GOOGLE_API_KEY",
    "secret.stripe": "STRIPE_KEY", "secret.hf": "HUGGINGFACE_TOKEN", "secret.jwt": "JWT",
    "secret.conn_string": "CONNECTION_STRING", "secret.password_assign": "PASSWORD",
}


def _ctx(words):
    """A context prefix: one of `words`, then up to 20 non-digit characters (': ', ' is ', '# ')."""
    return r"(?:" + words + r")\b[^\d\n]{0,20}?"


def _aba(d):
    d = [int(c) for c in d]
    return len(d) == 9 and (3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + d[2] + d[5] + d[8]) % 10 == 0


def _iban(s):
    s = re.sub(r"\s", "", s).upper()
    if not 15 <= len(s) <= 34:
        return False
    n = "".join(str(int(c, 36)) for c in s[4:] + s[:4])
    return int(n) % 97 == 1


def _nhs(d):
    d = re.sub(r"\D", "", d)
    if len(d) != 10:
        return False
    chk = 11 - sum(int(c) * w for c, w in zip(d[:9], range(10, 1, -1))) % 11
    return (0 if chk == 11 else chk) == int(d[9]) and chk != 10


_VIN_MAP = {**{str(i): i for i in range(10)}, **dict(zip("ABCDEFGH", range(1, 9))), **dict(zip("JKLMNPR", (1, 2, 3, 4, 5, 7, 9))),
            **dict(zip("STUVWXYZ", range(2, 10)))}


def _vin(s):
    s = s.upper()
    if len(s) != 17 or any(c not in _VIN_MAP for c in s):
        return False
    w = (8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)
    r = sum(_VIN_MAP[c] * x for c, x in zip(s, w)) % 11
    return s[8] == ("X" if r == 10 else str(r)) and len(set(s)) > 3


def _sin(d):
    d = re.sub(r"\D", "", d)
    return len(d) == 9 and luhn(d) and d[0] not in "08"


def _card(d):
    d = re.sub(r"\D", "", d)
    return 13 <= len(d) <= 19 and luhn(d) and len(set(d)) > 1


def _ipv4(s):
    return all(0 <= int(p) <= 255 for p in s.split("."))


def _high_entropy(s):
    return (_entropy(s) > 4.3 and re.search(r"\d", s) and re.search(r"[a-z]", s) and re.search(r"[A-Z]", s)
            and not s.startswith("{"))


class Entity:
    """type, kind (secret|pii), compiled regex, optional group to mask (default 0), optional validator(str)."""
    __slots__ = ("type", "kind", "title", "rx", "group", "valid", "pf")

    def __init__(self, type_, kind, title, rx, group=0, valid=None):
        self.type, self.kind, self.title, self.rx, self.group, self.valid = type_, kind, title, rx, group, valid
        self.pf = Prefiltered(rx)

    def spans(self, text, folded):
        out = []
        if self.pf.conds and not self.pf.possible(folded):
            return out
        for m in self.rx.finditer(text):
            s, e = m.span(self.group)
            if e > s and (self.valid is None or self.valid(m.group(self.group))):
                out.append((s, e))
        return out


ENTITIES = [Entity(SECRET_TYPES[fid], "secret", title, rx) for fid, title, rx in SECRET_RULES] + [
    Entity("HIGH_ENTROPY_TOKEN", "secret", "High-entropy token",
           re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_=-]{32,}(?![A-Za-z0-9+/_=-])"), valid=_high_entropy),
    Entity("AWS_SECRET_KEY", "secret", "AWS secret access key",
           re.compile(_ctx(r"aws_?secret(?:_access)?_?key|secret\s+access\s+key") + r"(?<![A-Za-z0-9/+])([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])", _I), 1),
    # Bedrock PII types
    Entity("US_SOCIAL_SECURITY_NUMBER", "pii", "US Social Security number",
           re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    Entity("US_INDIVIDUAL_TAX_IDENTIFICATION_NUMBER", "pii", "US ITIN",
           re.compile(r"\b9\d{2}-(?:5\d|6[0-5]|7\d|8[0-8]|9[0-2]|9[4-9])-\d{4}\b")),
    Entity("EMAIL", "pii", "Email address",
           re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){0,8}\.[a-z]{2,24}\b", _I)),
    Entity("PHONE", "pii", "Phone number",
           re.compile(r"(?<![\d-])(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?![\d-])|(?<![\w+])\+(?:[2-9]\d{0,2})(?:[\s.-]?\d{2,4}){3,5}(?![\d-])")),
    Entity("CREDIT_DEBIT_CARD_NUMBER", "pii", "Payment card number", CARD, valid=_card),
    Entity("CREDIT_DEBIT_CARD_CVV", "pii", "Card security code",
           re.compile(_ctx(r"cvv2?|cvc2?|csc|card\s+security\s+code") + r"(?<!\d)(\d{3,4})(?!\d)", _I), 1),
    Entity("CREDIT_DEBIT_CARD_EXPIRY", "pii", "Card expiry date",
           re.compile(_ctx(r"exp(?:iry|iration)?(?:\s+date)?|valid\s+thru|good\s+thru") + r"(?<!\d)((?:0[1-9]|1[0-2])\s?/\s?(?:\d{2}|20\d{2}))(?!\d)", _I), 1),
    Entity("PIN", "pii", "PIN", re.compile(r"\bPIN\b(?:\s+(?:code|number))?\s*(?:is|:|=|#)?\s*(?<!\d)(\d{4,8})(?!\d)"), 1),
    Entity("INTERNATIONAL_BANK_ACCOUNT_NUMBER", "pii", "IBAN",
           re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"), valid=_iban),
    Entity("SWIFT_CODE", "pii", "SWIFT/BIC code",
           re.compile(_ctx(r"swift|bic") + r"\b([A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b", _I), 1),
    Entity("US_BANK_ROUTING_NUMBER", "pii", "US bank routing number",
           re.compile(_ctx(r"routing|aba|rtn") + r"(?<!\d)(\d{9})(?!\d)", _I), 1, _aba),
    Entity("US_BANK_ACCOUNT_NUMBER", "pii", "US bank account number",
           re.compile(_ctx(r"(?:bank\s+|checking\s+|savings\s+)?account\s+(?:number|no\.?|#)|acct\.?\s*(?:number|no\.?|#)?") + r"(?<!\d)(\d{6,17})(?!\d)", _I), 1),
    Entity("US_PASSPORT_NUMBER", "pii", "US passport number",
           re.compile(_ctx(r"passport(?:\s+(?:number|no\.?|#))?") + r"\b([A-Z]?\d{8,9})\b", _I), 1),
    Entity("DRIVER_ID", "pii", "Driver's license number",
           re.compile(r"(?:driver'?s?\s+licen[cs]e|\bDL)\b[^\n]{0,20}?\b([A-Z0-9-]{5,16})\b", _I), 1,
           lambda s: bool(re.search(r"\d", s)) and sum(c.isdigit() for c in s) >= 4),
    Entity("LICENSE_PLATE", "pii", "License plate",
           re.compile(r"(?:licen[cs]e\s+plate|number\s+plate|plate\s+(?:number|no\.?|#))\b[^\n]{0,12}?\b([A-Z0-9][A-Z0-9 -]{1,8}[A-Z0-9])\b", _I), 1,
           lambda s: bool(re.search(r"\d", s))),
    Entity("VEHICLE_IDENTIFICATION_NUMBER", "pii", "Vehicle identification number",
           re.compile(r"\b[A-HJ-NPR-Z0-9]{17}\b", _I), valid=_vin),
    Entity("IP_ADDRESS", "pii", "IP address",
           re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"), valid=_ipv4),
    Entity("IP_ADDRESS", "pii", "IP address",
           re.compile(r"(?<![\w:])(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}(?![\w:])|(?<![\w:])(?:[0-9a-f]{1,4}:){1,6}:(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,5})?(?![\w:])", _I),
           valid=lambda s: s.count(":") >= 2 and any(c.isdigit() for c in s)),
    Entity("MAC_ADDRESS", "pii", "MAC address", re.compile(r"\b[0-9a-f]{2}(?:([:-])[0-9a-f]{2})(?:\1[0-9a-f]{2}){4}\b", _I)),
    Entity("URL", "pii", "URL", re.compile(r"\bhttps?://[^\s<>\"'`]{2,2000}", _I)),
    Entity("CA_SOCIAL_INSURANCE_NUMBER", "pii", "Canadian SIN",
           re.compile(_ctx(r"SIN|social\s+insurance(?:\s+number)?") + r"(?<!\d)(\d{3}[ -]?\d{3}[ -]?\d{3})(?!\d)"), 1, _sin),
    Entity("CA_HEALTH_NUMBER", "pii", "Canadian health number",
           re.compile(_ctx(r"health\s+(?:card|number|insurance\s+number)|OHIP|MSP|RAMQ|PHN") + r"(?<!\d)(\d{4}[ -]?\d{3}[ -]?\d{3})(?:[ -]?[A-Z]{2})?(?!\d)", _I), 1),
    Entity("UK_NATIONAL_HEALTH_SERVICE_NUMBER", "pii", "UK NHS number",
           re.compile(r"(?<!\d)(\d{3}[ -]?\d{3}[ -]?\d{4})(?!\d)"), 1, _nhs),
    Entity("UK_NATIONAL_INSURANCE_NUMBER", "pii", "UK National Insurance number",
           re.compile(r"\b(?!BG|GB|KN|NK|NT|TN|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D]\b")),
    Entity("UK_UNIQUE_TAXPAYER_REFERENCE_NUMBER", "pii", "UK UTR",
           re.compile(_ctx(r"UTR|unique\s+taxpayer\s+reference|tax\s+reference") + r"(?<!\d)(\d{5}\s?\d{5})(?!\d)", _I), 1),
    Entity("USERNAME", "pii", "Username",
           re.compile(r"\b(?:user\s?name|login|user\s?id)\s*(?:is|:|=)\s*[\"']?([A-Za-z0-9._@-]{3,64})", _I), 1),
    Entity("AGE", "pii", "Age",
           re.compile(r"\b(?:aged?\s*(?:is\s+|:\s*)?\d{1,3}\b|\d{1,3}\s*(?:years?|yrs?)[\s-]old)\b", _I)),
]



class SecretFormat:
    """One gitleaks rule as a masking entity (type SECRET): runs only when one of its keywords is in the text, masks
    the first group that matched (else the whole match), and drops a value under its entropy floor or on an
    allowlist."""
    __slots__ = ("type", "kind", "title", "rx", "entropy", "keywords", "allow", "stop")

    def __init__(self, rid, pattern, ignorecase, entropy, keywords, allow, stop):
        self.type, self.kind, self.title = "SECRET", "secret", rid.replace("-", " ")
        self.rx = re.compile(pattern, re.IGNORECASE if ignorecase else 0)
        self.entropy, self.keywords, self.stop = entropy, keywords, stop + _GLOBAL_STOP
        self.allow = [re.compile(a) for a in allow] + _GLOBAL_ALLOW

    def spans(self, text, folded):
        if self.keywords and not any(k in folded for k in self.keywords):
            return []
        out = []
        for m in self.rx.finditer(text):
            g = next((i for i in range(1, (m.re.groups or 0) + 1) if m.group(i)), 0)
            s, e = m.span(g)
            v = text[s:e]
            if e <= s or (self.entropy and _entropy(v) < self.entropy):
                continue
            low = v.lower()
            if any(w in low for w in self.stop) or any(a.search(v) for a in self.allow):
                continue
            out.append((s, e))
        return out


_GLOBAL_ALLOW = [re.compile(a) for a in GLOBAL_ALLOW_REGEXES]
_GLOBAL_STOP = GLOBAL_STOPWORDS
SECRET_FORMATS = [SecretFormat(*r) for r in GITLEAKS_RULES]
ENTITIES += SECRET_FORMATS

PII_TYPES = sorted({e.type for e in ENTITIES if e.kind == "pii"})
SECRET_TYPES_ALL = sorted({e.type for e in ENTITIES if e.kind == "secret"})
NER_ONLY = ("NAME", "ADDRESS")
BEDROCK_PII = (
    "ADDRESS", "AGE", "NAME", "EMAIL", "PHONE", "USERNAME", "PASSWORD", "DRIVER_ID", "LICENSE_PLATE",
    "VEHICLE_IDENTIFICATION_NUMBER", "CREDIT_DEBIT_CARD_CVV", "CREDIT_DEBIT_CARD_EXPIRY", "CREDIT_DEBIT_CARD_NUMBER",
    "PIN", "INTERNATIONAL_BANK_ACCOUNT_NUMBER", "SWIFT_CODE", "IP_ADDRESS", "MAC_ADDRESS", "URL", "AWS_ACCESS_KEY",
    "AWS_SECRET_KEY", "US_BANK_ACCOUNT_NUMBER", "US_BANK_ROUTING_NUMBER", "US_INDIVIDUAL_TAX_IDENTIFICATION_NUMBER",
    "US_PASSPORT_NUMBER", "US_SOCIAL_SECURITY_NUMBER", "CA_HEALTH_NUMBER", "CA_SOCIAL_INSURANCE_NUMBER",
    "UK_NATIONAL_HEALTH_SERVICE_NUMBER", "UK_NATIONAL_INSURANCE_NUMBER", "UK_UNIQUE_TAXPAYER_REFERENCE_NUMBER")
KNOWN_TYPES = set(PII_TYPES) | set(SECRET_TYPES_ALL) | set(NER_ONLY)

# Defaults: secrets, SSN, IBAN and cards, plus the other high-risk identifiers.
_MASK_BY_DEFAULT = {
    "US_SOCIAL_SECURITY_NUMBER", "US_INDIVIDUAL_TAX_IDENTIFICATION_NUMBER", "CREDIT_DEBIT_CARD_NUMBER",
    "CREDIT_DEBIT_CARD_CVV", "CREDIT_DEBIT_CARD_EXPIRY", "PIN", "INTERNATIONAL_BANK_ACCOUNT_NUMBER",
    "US_BANK_ROUTING_NUMBER", "US_BANK_ACCOUNT_NUMBER", "US_PASSPORT_NUMBER", "CA_SOCIAL_INSURANCE_NUMBER",
    "CA_HEALTH_NUMBER", "UK_NATIONAL_HEALTH_SERVICE_NUMBER", "UK_NATIONAL_INSURANCE_NUMBER",
    "UK_UNIQUE_TAXPAYER_REFERENCE_NUMBER", "DRIVER_ID"}
DEFAULT_ACTIONS = {t: "mask" for t in SECRET_TYPES_ALL} | {t: ("mask" if t in _MASK_BY_DEFAULT else "detect_only")
                                                         for t in PII_TYPES}


def resolve_actions(entities=None):
    """{TYPE: action} from a policy `entities` map (with SECRETS / PII / * shortcuts) over DEFAULT_ACTIONS."""
    entities = entities or {}
    out = dict(DEFAULT_ACTIONS)
    if "*" in entities:
        out = {t: entities["*"] for t in out}
    for group, types in (("SECRETS", SECRET_TYPES_ALL), ("PII", PII_TYPES)):
        if group in entities:
            out.update({t: entities[group] for t in types})
    out.update({t: a for t, a in entities.items() if t not in ("*", "SECRETS", "PII")})
    return out


class SensitiveInfo:
    """One configured sensitive-information detector. scan(text) -> (findings, masked_text, counts)."""
    id, version, category, cost_class, deterministic = "sensitive_information", "1", "sensitive_information", "rule", True

    def __init__(self, cfg=None):
        cfg = cfg or {}
        self.actions = resolve_actions(cfg.get("entities"))
        self.custom = []
        if cfg.get("regexes"):
            from ..core.saferegex import SafeRegex
            for r in cfg["regexes"]:
                self.custom.append((r["name"].upper().replace(" ", "_"), r.get("action", "mask"),
                                    r.get("description") or r["name"], SafeRegex(r["pattern"], r.get("flags", ""))))
        self.ner = None
        if cfg.get("ner"):
            from .presidio import PresidioNER
            self.ner = PresidioNER(cfg["ner"])

    def matches(self, text):
        """[(start, end, type, action, title)] for every entity with an action, overlaps resolved."""
        folded = fold(text)
        hits = []
        for e in ENTITIES:
            act = self.actions.get(e.type)
            if act in ACTIONS:
                hits += [(s, t, e.type, act, e.title) for s, t in e.spans(text, folded)]
        for name, act, title, rx in self.custom:
            hits += [(s, t, name, act, title) for s, t in rx.spans(text)]
        if self.ner is not None:
            for s, t, typ in self.ner.spans(text):
                act = self.actions.get(typ, "mask")
                if act in ACTIONS:
                    hits.append((s, t, typ, act, typ.replace("_", " ").title()))
        rank = {"block": 2, "mask": 1, "detect_only": 0}
        generic = ("HIGH_ENTROPY_TOKEN", "URL", "PHONE", "SECRET")     # lose ties to a specific type over the same span
        # The strongest action wins an overlap (a masked key inside a detect-only URL is still masked); within an
        # action, leftmost-longest, and a generic type loses a tie to a specific one.
        hits.sort(key=lambda h: (-rank[h[3]], h[0], -(h[1] - h[0]), h[2] in generic))
        starts, ends, out = [], [], []
        for h in hits:
            i = bisect.bisect_right(starts, h[0])
            if (i and ends[i - 1] > h[0]) or (i < len(starts) and starts[i] < h[1]):
                continue
            starts.insert(i, h[0])
            ends.insert(i, h[1])
            out.append(h)
        return sorted(out)

    def scan(self, text):
        from ..core.saferegex import RegexTimeout
        try:
            hits = self.matches(text)
        except RegexTimeout as e:
            return [{"id": "sensitive.regex_timeout", "category": "sensitive_information", "severity": "medium",
                     "title": "Custom regex timed out", "detail": str(e), "evidence": "", "source": "rules",
                     "action": "review"}], text, {}
        findings, counts, seen, parts, pos = [], {}, set(), [], 0
        for s, e, typ, act, title in hits:
            if act == "mask":
                parts += [text[pos:s], "{" + typ + "}"]
                pos = e
                counts[typ] = counts.get(typ, 0) + 1
            if (typ, act) not in seen:
                seen.add((typ, act))
                findings.append({"id": f"sensitive.{typ.lower()}", "category": "sensitive_information",
                                 "sub_type": typ, "severity": SEV[act], "title": title,
                                 "detail": {"block": "Blocked by policy.", "mask": "Masked as {" + typ + "}.",
                                            "detect_only": "Detected (no action)."}[act],
                                 "evidence": _mask(text[s:e]), "source": "rules", "action": act,
                                 "spans": [[s, e]]})
        parts.append(text[pos:])
        return findings, "".join(parts), counts


_default = None


def mask_default(text):
    """Mask everything DEFAULT_ACTIONS masks: what any model or remote detector may see. {"text", "counts"}."""
    global _default
    if _default is None:
        _default = SensitiveInfo()
    _f, masked, counts = _default.scan(text)
    return {"text": masked, "counts": counts}


def mask_linked(*texts):
    """Mask like mask_default, numbering each placeholder by value across all `texts` ({IBAN_1}, {IBAN_2}): a model
    comparing them (the account a task names, the one a call pays) sees which values are the same without seeing
    any. Returns the masked texts in order."""
    global _default
    if _default is None:
        _default = SensitiveInfo()
    ids, out = {}, []
    for text in texts:
        parts, pos = [], 0
        for s, e, typ, act, _title in _default.matches(text):
            if act != "mask":
                continue
            key = (typ, re.sub(r"[\s-]", "", text[s:e]).lower())
            n = ids.setdefault(key, sum(k[0] == typ for k in ids) + 1)
            parts += [text[pos:s], f"{{{typ}_{n}}}"]
            pos = e
        parts.append(text[pos:])
        out.append("".join(parts))
    return out

