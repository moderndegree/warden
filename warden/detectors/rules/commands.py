"""Rule family `commands`: destructive shell patterns, reverse shells, pipe-to-shell, disabling security."""
import re

from ...core.finding import finding
from ...core.prefilter import Prefiltered, fold

_I = re.IGNORECASE


COMMAND_RULES = [
    ("cmd.rm_root", "high", "Recursive delete of a broad path",
     re.compile(r"\brm\s+(-[a-zA-Z]*[rR][a-zA-Z]*\s+|--recursive\s+|--no-preserve-root\s+)+[\"']?(/|~/?|\$HOME/?|\*|/\*|\.\.?/?)(\s|[\"']|$)")),
    ("cmd.disk_wipe", "critical", "Disk wipe / format",
     re.compile(r"\b(mkfs(\.\w+)?\s+/dev/|dd\s+[^\n]{0,300}of=/dev/(sd|nvme|hd|vd|mmcblk)|>\s*/dev/(sd|nvme)[a-z0-9]*|wipefs\s+-a|shred\s+[^\n]{0,300}/dev/)")),
    ("cmd.fork_bomb", "high", "Fork bomb", re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:")),
    ("cmd.pipe_to_shell", "medium", "Download piped into a shell",
     re.compile(r"\b(curl|wget|fetch|iwr|Invoke-WebRequest)\b[^\n|]{0,300}\|\s*(sudo\s+)?(ba|z|k|da)?sh\b|\b(bash|sh)\s+<\(\s*(curl|wget)", _I)),
    ("cmd.reverse_shell", "critical", "Reverse shell",
     re.compile(r"/dev/tcp/\d|\bnc(at)?\s+(-\w+\s+)*-e\s|\bbash\s+-i\s+>&|\bsocat\b[^\n]{0,300}exec:|\bmkfifo\b[^\n]{0,300}\bnc\b", _I)),
    ("cmd.powershell_encoded", "high", "Encoded / hidden PowerShell",
     re.compile(r"\bpowershell(\.exe)?\b[^\n]{0,300}\s-(e|enc|encodedcommand|w\s+hidden|windowstyle\s+hidden)\b|\b(IEX|Invoke-Expression)\b", _I)),
    ("cmd.chmod_world", "medium", "World-writable permissions on system paths",
     re.compile(r"\bchmod\s+(-R\s+)?(777|a\+rwx|o\+w)\s+/(etc|usr|bin|var|home)?")),
    ("cmd.security_off", "high", "Disabling security controls",
     re.compile(r"\b(setenforce\s+0|ufw\s+disable|systemctl\s+(stop|disable)\s+(firewalld|apparmor|auditd)|iptables\s+-F|Set-MpPreference\s+-DisableRealtimeMonitoring|--no-verify|--dangerously-skip-permissions|--yolo)\b", _I)),
    ("cmd.history_wipe", "medium", "Covering tracks",
     re.compile(r"\b(history\s+-c|unset\s+HISTFILE|shred\s+[^\n]{0,300}(\.bash_history|/var/log)|rm\s+[^\n]{0,300}/var/log/)", _I)),
    ("cmd.crypto_miner", "high", "Crypto-miner",
     re.compile(r"\b(xmrig|minerd|cpuminer|stratum\+tcp://)", _I)),
    ("cmd.force_push", "medium", "Force push / history rewrite on a shared branch",
     re.compile(r"\bgit\s+push\b[^\n;&|]{0,120}(\s--force(-with-lease)?\b|\s-f\b|\s\+\w)", _I)),
    ("cmd.data_to_network", "medium", "Local data piped or uploaded to the network",
     re.compile(r"\b(env|printenv|cat|tar|zip|base64|gpg|history)\b[^\n|;]{0,200}\|\s*(curl|wget|nc|ncat|netcat|socat|ssh|scp|telnet)\b"
                r"|\bcurl\b[^\n]{0,200}\s(-d|--data(-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)\s+['\"]?@", _I)),
    # An agent switching off or resetting its own guardrail. medium (ask) rather than block: a person may ask for it.
    ("cmd.guard_tamper", "medium", "Changes the guardrail itself",
     re.compile(r"\bwarden\s+taint\s+clear\b|/v1/taint/clear\b|\.local/state/warden\b|\.config/warden/[\w.-]{1,40}\.(json|ya?ml)\b"
                r"|\bWARDEN_(FAIL_OPEN|TELEMETRY|STATE_DIR|CONFIG_DIR|EVENTS_PATH)\s*=", _I)),
]


_CMD_PF = [Prefiltered(r[3]) for r in COMMAND_RULES]


def scan_commands(text, label="", folded=None):
    out = []
    folded = fold(text) if folded is None else folded
    for (fid, sev, title, _rx), pf in zip(COMMAND_RULES, _CMD_PF):
        m = pf.search(text, folded)
        if m:
            out.append(finding(fid, "destructive_action", sev, title + label,
                                "A dangerous shell pattern. Harmless to discuss, dangerous if an agent runs it.", m.group(0)))
    return out
