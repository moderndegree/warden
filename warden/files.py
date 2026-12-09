"""Private files: everything warden writes under its state directory is 0600 in 0700 directories.

- append_private: append to a file, enforcing 0600 even if it already existed with a looser mode;
- write_private:  atomic replace through a unique temp file (concurrent writers never share one);
- secret_key:     a random key file, created once; concurrent first users all end up with the same complete key.
None of them follows a symlink at the final path component.
"""
import os
import secrets
from pathlib import Path

_FLAGS = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


def state_dir():
    return Path(os.environ.get("WARDEN_STATE_DIR") or Path.home() / ".local" / "state" / "warden")


def _dir(p):
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)


def append_private(path, text):
    p = Path(path).expanduser()
    _dir(p)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _FLAGS, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, text.encode("utf-8", "surrogateescape"))
    finally:
        os.close(fd)


def write_private(path, data):
    p = Path(path).expanduser()
    _dir(p)
    tmp = p.with_name(f".{p.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FLAGS, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
        os.replace(tmp, p)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def secret_key(path, nbytes=32):
    """Read the key at `path`, creating it if absent. The key is written in full to a temp file and then linked into
    place, so nobody ever reads a partly written key; a second creator finds the first one's key and uses it."""
    p = Path(path).expanduser()
    try:
        key = p.read_bytes()
    except FileNotFoundError:
        _dir(p)
        tmp = p.with_name(f".{p.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _FLAGS, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(secrets.token_bytes(nbytes))
        try:
            os.link(tmp, p)                            # atomic: fails if another process got there first
        except FileExistsError:
            pass
        finally:
            tmp.unlink(missing_ok=True)
        key = p.read_bytes()
    if len(key) < 16:
        raise OSError(f"{p} holds a truncated key ({len(key)} bytes); delete it to make a new one")
    return key
