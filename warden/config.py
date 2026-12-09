"""Config loading. Files are re-read on every call so edits apply without a restart.

Lookup order: $WARDEN_CONFIG_DIR if it is set and non-empty (it is then the only place looked at), else
~/.config/warden; then the packaged defaults (warden/defaults/). A $WARDEN_CONFIG_DIR naming a directory without a
guard.json never falls through to ~/.config/warden, so tests, CI and evals that point it elsewhere can't pick up a
machine's own policy by accident. An empty value counts as unset.
"""
import json
import os
from pathlib import Path

DEFAULTS = Path(__file__).resolve().parent / "defaults"


def config_dir():
    d = Path(os.environ.get("WARDEN_CONFIG_DIR") or "~/.config/warden").expanduser()
    return d if (d / "guard.json").is_file() else DEFAULTS


def path(name):
    return config_dir() / name


def load(name):
    return json.loads(path(name).read_text())


def mtime(name):
    return path(name).stat().st_mtime_ns
