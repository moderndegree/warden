"""Rule family `secrets` (developer secrets plus personal data) and redaction."""
import math
import re

from ..core.finding import finding
from ..core.prefilter import Prefiltered, fold
from .pii import _PII_PF, CARD, PII_RULES, luhn

_I = re.IGNORECASE


SECRET_RULES = [
    ("secret.private_key", "Private key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----")),
    ("secret.aws_key", "AWS access key", re.compile(r"\b(AKIA|ASIA|AGPA|AROA)[0-9A-Z]{16}\b")),
    ("secret.anthropic", "Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("secret.openrouter", "OpenRouter API key", re.compile(r"\bsk-or-v1-[A-Za-z0-9]{32,}")),
    ("secret.openai", "OpenAI-style API key", re.compile(r"\bsk-(?!ant-|or-v1-)(proj-|svcacct-)?[A-Za-z0-9_-]{20,}")),
    ("secret.xai", "xAI API key", re.compile(r"\bxai-[A-Za-z0-9]{40,}")),
    ("secret.gitlab", "GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("secret.npm", "npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("secret.pypi", "PyPI token", re.compile(r"\bpypi-AgE[A-Za-z0-9_-]{50,}")),
    ("secret.sendgrid", "SendGrid key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b")),
    ("secret.discord", "Discord bot token", re.compile(r"\b[MNO][A-Za-z\d_-]{23,27}\.[\w-]{6}\.[\w-]{27,40}\b")),
    ("secret.telegram", "Telegram bot token", re.compile(r"\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b")),
    ("secret.digitalocean", "DigitalOcean token", re.compile(r"\bdo[por]_v1_[a-f0-9]{64}\b")),
    ("secret.tailscale", "Tailscale key", re.compile(r"\btskey-(auth|api|client|webhook)-[A-Za-z0-9-]{20,}")),
    ("secret.age", "age secret key", re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b")),
    ("secret.azure", "Azure storage key", re.compile(r"AccountKey=[A-Za-z0-9+/=]{40,}")),
    ("secret.gcp_sa", "Google service-account key", re.compile(r"\"private_key_id\"\s*:\s*\"[a-f0-9]{20,}\"")),
    ("secret.bearer", "Authorization header", re.compile(r"\bAuthorization\s*:\s*(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{16,}", _I)),
    ("secret.url_credentials", "Credentials in a URL", re.compile(r"\b[a-z][a-z0-9+.-]{1,15}://[^/\s:@]{1,64}:[^/\s@]{3,}@[^\s/]+", _I)),
    ("secret.env_assign", "Secret in an environment assignment",
     re.compile(r"(?m)^[ \t]*(export[ \t]+)?[A-Z][A-Z0-9_]{0,40}(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]{0,40}[ \t]*=[ \t]*[\"']?[^\s\"'$]{8,}")),
    ("secret.github", "GitHub token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{40,}")),
    ("secret.slack", "Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("secret.google", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("secret.stripe", "Stripe key", re.compile(r"\b(sk|rk)_(live|test)_[A-Za-z0-9]{20,}")),
    ("secret.hf", "Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}")),
    ("secret.jwt", "JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("secret.conn_string", "Connection string with password",
     re.compile(r"\b(postgres(ql)?|mysql|mongodb(\+srv)?|redis|amqp|mssql)://[^:\s/]+:[^@\s]+@", _I)),
    ("secret.password_assign", "Password / secret assignment",
     re.compile(r"\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*[\"']?[^\s\"']{6,}", _I)),
]


def _entropy(s):
    from collections import Counter
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def _mask(s):
    return s[:4] + "…" + s[-2:] if len(s) > 8 else "…"


_SECRET_PF = [Prefiltered(r[2]) for r in SECRET_RULES]


def scan_secrets(text):
    out = []
    folded = fold(text)
    for (fid, title, _rx), pf in zip(SECRET_RULES, _SECRET_PF):
        m = pf.search(text, folded)
        if m:
            out.append(finding(fid, "secret", "high", title,
                                "Credentials leak to whatever model reads them. Keep this text local or redact it; rotate the secret if it is real.",
                                _mask(m.group(0))))
    if not out:   # gitleaks' formats (detectors/secret_formats.py), when no format above matched
        from .sensitive import SECRET_FORMATS
        for e in SECRET_FORMATS:
            sp = e.spans(text, folded)
            if sp:
                out.append(finding("secret.format", "secret", "high", f"Secret ({e.title})",
                                    "Credentials leak to whatever model reads them. Keep this text local or redact it; rotate the secret if it is real.",
                                    _mask(text[sp[0][0]:sp[0][1]])))
                break
    if not out:   # generic high-entropy token
        for tok in re.findall(r"[A-Za-z0-9+/_=-]{32,}", text):
            if (_entropy(tok) > 4.3 and re.search(r"\d", tok) and re.search(r"[a-z]", tok)
                    and re.search(r"[A-Z]", tok)):
                out.append(finding("secret.high_entropy", "secret", "medium", "High-entropy token (possible secret)",
                                    "", _mask(tok)))
                break
    for (fid, title, sev, _rx), pf in zip(PII_RULES, _PII_PF):
        m = pf.search(text, folded)
        if m:
            out.append(finding(fid, "pii", sev, title, "Personal data; keep it local or redact it before it leaves this machine.", _mask(m.group(0))))
    for m in CARD.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn(digits) and len(set(digits)) > 1:
            out.append(finding("pii.card", "pii", "high", "Payment card number (passes Luhn)", "", _mask(digits)))
            break
    return out


def redact(text):
    """Mask secrets and high-risk personal data with {TYPE} placeholders (detectors/sensitive.py, default actions).
    Returns {"text": masked, "counts": {TYPE: n}}. Applied before any model or remote detector sees the text."""
    from .sensitive import mask_default
    return mask_default(text)


