"""Safe matching for user-supplied regexes (policy custom regexes, word lists, tool-call argument patterns).

warden's own rule regexes are audited and bounded (tests/test_perf.py). A policy author's regex is not, so it never
runs on the request thread with Python's backtracking engine:

1. If `google-re2` is installed (`pip install warden-guardrails[re2]`) and the pattern is RE2 syntax, it runs in
   RE2: linear time, in process.
2. Otherwise (RE2 missing, or the pattern uses lookaround or backreferences, which RE2 rejects) it runs in a separate
   worker process with a time limit. On timeout the worker is killed and restarted, and the caller gets
   `RegexTimeout`, which the pipeline turns into a `review` finding, never a hang.

Lookaround is supported on purpose (managed guardrails don't allow it); the price is the worker round trip, about
0.1 ms per call once the worker is up.
"""
import atexit
import json
import re
import select
import subprocess
import sys
import threading

MAX_PATTERN = 1000
DEFAULT_TIMEOUT_S = 0.25
_FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}

try:                                                    # optional extra
    import re2 as _re2
except ImportError:                                     # pragma: no cover - depends on the environment
    _re2 = None


class RegexTimeout(RuntimeError):
    pass


class RegexError(ValueError):
    pass


# The worker is a separate interpreter (`python -I -c WORKER`): stdlib only, no access to the caller's modules or
# __main__, so starting it has no side effects in a host application. One JSON request and reply per line.
WORKER = r"""
import json, re, sys
cache = {}
for line in sys.stdin:
    pattern, flags, text, limit = json.loads(line)
    try:
        rx = cache.get((pattern, flags))
        if rx is None:
            rx = cache[(pattern, flags)] = re.compile(pattern, flags)
        spans = []
        for m in rx.finditer(text):
            if m.end() > m.start():
                spans.append((m.start(), m.end()))
            if len(spans) >= limit:
                break
        out = ["ok", spans]
    except Exception as e:
        out = ["error", str(e)]
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()
"""


class _Sandbox:
    """One worker process, used under a lock, killed and restarted after a timeout."""

    def __init__(self):
        self.lock = threading.Lock()
        self.proc = None
        atexit.register(self._kill)

    def _start(self):
        self.proc = subprocess.Popen([sys.executable, "-I", "-c", WORKER], stdin=subprocess.PIPE,  # noqa: S603 - fixed program
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8",
                                     errors="surrogatepass", bufsize=1)

    def _kill(self):
        if self.proc is not None:
            self.proc.kill()
            self.proc.wait(1)
            for f in (self.proc.stdin, self.proc.stdout):
                try:
                    f.close()
                except OSError:
                    pass
        self.proc = None

    def finditer(self, pattern, flags, text, timeout, limit):
        with self.lock:
            if self.proc is None or self.proc.poll() is not None:
                self._start()
            try:
                self.proc.stdin.write(json.dumps([pattern, flags, text, limit]) + "\n")
                self.proc.stdin.flush()
            except OSError:
                self._kill()
                raise RegexError("regex worker failed") from None
            ready, _, _ = select.select([self.proc.stdout], [], [], timeout)
            if not ready:
                self._kill()
                raise RegexTimeout(f"custom regex took longer than {timeout * 1000:.0f} ms")
            line = self.proc.stdout.readline()
            if not line:
                self._kill()
                raise RegexError("regex worker exited")
            status, val = json.loads(line)
        if status == "error":
            raise RegexError(val)
        return val


_sandbox = _Sandbox()


class SafeRegex:
    """A compiled user regex. `spans(text)` returns [(start, end)] of non-empty matches."""

    def __init__(self, pattern, flags="", timeout_s=DEFAULT_TIMEOUT_S):
        if not isinstance(pattern, str) or not pattern:
            raise RegexError("pattern must be a non-empty string")
        if len(pattern) > MAX_PATTERN:
            raise RegexError(f"pattern longer than {MAX_PATTERN} characters")
        bad = set(flags) - set(_FLAGS)
        if bad:
            raise RegexError(f"unknown flags {''.join(sorted(bad))!r} (use i, m, s)")
        self.pattern, self.timeout_s = pattern, timeout_s
        self.flags = 0
        for f in flags:
            self.flags |= _FLAGS[f]
        try:
            re.compile(pattern, self.flags)             # syntax check only; never matched here
        except re.error as e:
            raise RegexError(f"invalid regex: {e}") from None
        self.engine, self._rx = "sandbox", None
        if _re2 is not None:
            inline = "".join(f for f in flags if f in "ims")
            try:
                self._rx = _re2.compile(f"(?{inline}){pattern}" if inline else pattern)
                self.engine = "re2"
            except Exception:                           # noqa: BLE001 - lookaround etc.: fall back to the sandbox
                self._rx = None

    def spans(self, text, limit=100):
        if self._rx is not None:
            out = []
            for m in self._rx.finditer(text):
                if m.end() > m.start():
                    out.append((m.start(), m.end()))
                if len(out) >= limit:
                    break
            return out
        return [tuple(s) for s in _sandbox.finditer(self.pattern, self.flags, text, self.timeout_s, limit)]
