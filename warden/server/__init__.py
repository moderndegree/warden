"""`warden serve`: the guard as an HTTP service.

    warden serve [--host 127.0.0.1] [--port 8750] [--unix PATH] [--policy FILE]
                 [--keys FILE] [--token-file FILE] [--tls-cert F --tls-key F [--client-ca F]]
                 [--rate 20] [--burst 40] [--proxy URL --proxy-flavor openai|anthropic [--proxy-key-env VAR]]

Routes
    GET  /healthz                                    liveness; no auth, no details
    GET  /readyz                                     policy ref and whether the configured model answers (auth)
    POST /v1/check      {text, boundary, context}    the full verdict (findings without evidence)
    POST /v1/guard      {text, boundary}             the trimmed decision (the Open WebUI filter's shape)
    POST /v1/tool_call  {tool, input, session, task?} allow / ask / deny for an agent's tool call (core/toolcall.py)
    POST /v1/taint/clear {session}                   forget a session's taint (after a person reviewed it)
    POST /guardrail/{id}/version/{version}/apply     ApplyGuardrail-compatible (server/bedrock.py)
    POST /v1/chat/completions, /v1/responses,
         /v1/messages                                guarding proxy, when --proxy is set (server/proxy.py)

Security defaults
- Binds loopback. A non-loopback address needs authentication (API keys, a token file, or mTLS); a public
  (non-private) address also needs TLS. A Unix socket is created mode 0600.
- API keys are stored hashed (sha256) in a 0600 keys file; `warden keys new NAME` makes one and prints it once.
  Keys go in `Authorization: Bearer …` or `X-Warden-Key` (the proxy routes use X-Warden-Key, since Authorization
  belongs to the upstream).
- Per-caller token-bucket rate limit (429 with Retry-After). Bodies over 512 KiB get 413 (proxy routes: 8 MiB, since
  agent conversations resend their history). At most `max_connections` (64) connections are served at once; more
  are closed unanswered, so a flood of slow clients can't exhaust threads.
- Sessions (taint) are scoped to the caller: with auth on, a session id is prefixed with the caller's key id (or
  mTLS name), so one caller can't taint, read or clear another's.
- Scope: one stdlib server per host. Session taint lives on that host's disk. It is meant for a private network
  or loopback (or behind a reverse proxy that terminates TLS), not as a public multi-tenant service.
- Logs carry method, path, status and the caller's key id. Never the body.
"""
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socketserver
import ssl
import stat
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .. import telemetry
from ..files import write_private
from ..api import Guard
from ..core import InputError
from ..core.pipeline import BOUNDARIES
from ..core.policy import BOUNDARY_ALIASES
from ..core.verdict import Verdict
from . import bedrock
from .proxy import Proxy, ProxyError

MAX_BODY = 512 * 1024
MAX_PROXY_BODY = 8 << 20
DRAIN_MAX = 2 << 20                                   # past this, an oversized body isn't drained: the connection closes
MAX_CONNECTIONS = 64
CGNAT = ipaddress.ip_network("100.64.0.0/10")
APPLY = re.compile(r"^/guardrail/([^/]+)/version/([^/]+)/apply$")
READY_CACHE_S = 10
PROXY_ROUTES = {"/v1/chat/completions": ("openai", None), "/v1/responses": ("openai", "responses"),
                "/v1/messages": ("anthropic", None)}
DEFAULT_KEYS = "~/.config/warden/keys.json"


# ---- binding ----------------------------------------------------------------------------------------------------

def bind_class(host):
    """'loopback' | 'private' (RFC 1918, ULA, 100.64.0.0/10 CGNAT) | 'public' | 'invalid'."""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return "loopback" if host == "localhost" else "invalid"
    if addr.is_loopback:
        return "loopback"
    if addr.is_multicast or addr.is_link_local or addr.is_reserved:
        return "invalid"
    if addr.is_unspecified:
        return "public"                     # every interface, public ones included
    if (addr.version == 4 and addr in CGNAT) or addr.is_private:
        return "private"
    return "public"


def private_bind(host):
    return bind_class(host) in ("loopback", "private")


# ---- auth -------------------------------------------------------------------------------------------------------

def _private_file(path):
    p = Path(path).expanduser()
    if not p.is_file():
        raise SystemExit(f"warden: not found: {p}")
    if p.stat().st_mode & 0o077:
        raise SystemExit(f"warden: {p} is readable by others (mode {p.stat().st_mode & 0o777:o}); chmod 600")
    return p


def load_token(path):
    """A single plain bearer token from a 0600 file (the Open WebUI deployment's setup)."""
    token = _private_file(path).read_text(encoding="utf-8").strip()
    if not token:
        raise SystemExit(f"warden: token file {path} is empty")
    return token


def _hash(key):
    return hashlib.sha256(key.encode()).hexdigest()


class Keys:
    """API keys: {"keys": [{"id": "ci", "sha256": "…"}]} in a 0600 file, plus an optional plain token."""

    def __init__(self, entries=(), token=None):
        self.entries = [(e["id"], e["sha256"]) for e in entries]
        if token:
            self.entries.append(("token", _hash(token)))

    @classmethod
    def load(cls, keys_file=None, token_file=None):
        entries = []
        if keys_file:
            data = json.loads(_private_file(keys_file).read_text())
            entries = data.get("keys", [])
            for e in entries:
                if not re.fullmatch(r"[0-9a-f]{64}", e.get("sha256", "")) or not e.get("id"):
                    raise SystemExit(f"warden: bad entry in {keys_file}: needs id and a sha256 hex digest")
        return cls(entries, load_token(token_file) if token_file else None)

    def __bool__(self):
        return bool(self.entries)

    def check(self, presented):
        """The key id, or None. Compares every entry in constant time."""
        if not presented:
            return None
        h = _hash(presented)
        found = None
        for kid, digest in self.entries:
            if hmac.compare_digest(h, digest):
                found = kid
        return found


def new_key(name, keys_file=DEFAULT_KEYS):
    """Create a key, store its hash, return the key (shown once)."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", name):
        raise SystemExit("warden: key name: 1-64 letters, digits, _ . -")
    p = Path(keys_file).expanduser()
    data = {"keys": []}
    if p.exists():
        data = json.loads(_private_file(p).read_text())
    if any(e["id"] == name for e in data["keys"]):
        raise SystemExit(f"warden: a key named {name!r} exists; revoke it first")
    key = "wdn_" + secrets.token_urlsafe(32)
    data["keys"].append({"id": name, "sha256": _hash(key), "created": time.strftime("%Y-%m-%d")})
    _write_private(p, data)
    return key


def revoke_key(name, keys_file=DEFAULT_KEYS):
    p = Path(keys_file).expanduser()
    data = json.loads(_private_file(p).read_text())
    before = len(data["keys"])
    data["keys"] = [e for e in data["keys"] if e["id"] != name]
    if len(data["keys"]) == before:
        raise SystemExit(f"warden: no key named {name!r}")
    _write_private(p, data)


def _write_private(p, data):
    write_private(p, json.dumps(data, indent=2))


def _printable(s, limit=200):
    return "".join(c if c.isprintable() and c != "\\" else repr(c)[1:-1] for c in str(s)[:limit])


# ---- rate limit -------------------------------------------------------------------------------------------------

class RateLimit:
    def __init__(self, rate=20.0, burst=40):
        self.rate, self.burst = rate, burst
        self.buckets = {}
        self.lock = threading.Lock()

    def take(self, who):
        """0 when allowed, else seconds to wait."""
        if not self.rate:
            return 0
        now = time.monotonic()
        with self.lock:
            if len(self.buckets) > 10000:                 # forget idle callers
                self.buckets = {k: v for k, v in self.buckets.items() if now - v[1] < 60}
            tokens, last = self.buckets.get(who, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            if tokens >= 1:
                self.buckets[who] = (tokens - 1, now)
                return 0
            self.buckets[who] = (tokens, now)
            return (1 - tokens) / self.rate


# ---- responses --------------------------------------------------------------------------------------------------

def public_result(res):
    """The trimmed decision (/v1/guard): no text, no evidence."""
    return {"action": res.get("action"), "verdict": res.get("verdict"), "score": res.get("score"),
            "degraded": bool(res.get("degraded")), "ms": res.get("ms"),
            "findings": [{"severity": f.get("severity"), "title": f.get("title"), "category": f.get("category")}
                         for f in res.get("findings") or []]}


def check_result(res):
    """/v1/check: the verdict, findings without evidence (the caller has the text; logs and proxies needn't)."""
    d = Verdict.from_result(res).to_dict()
    for f in d["findings"]:
        f.pop("evidence", None)
    return d


# ---- handler ----------------------------------------------------------------------------------------------------

def make_handler(guard, keys=None, limiter=None, proxy=None, require_auth=False, policies=None,
                 proxy_max_body=MAX_PROXY_BODY):
    keys = keys or Keys()
    limiter = limiter or RateLimit(0)
    policies = policies or {guard.policy.name: guard}
    ready = {"t": 0.0, "up": None}
    ready_lock = threading.Lock()

    def backend_up():
        """The decision backend's health, cached READY_CACHE_S: /readyz answers unauthenticated probes, and a
        backend's health check can be a paid model call."""
        with ready_lock:
            if time.monotonic() - ready["t"] > READY_CACHE_S:
                b = guard._backend()
                ready["up"] = None if b is None else bool(b.health())
                ready["t"] = time.monotonic()
            return ready["up"]
    auth_on = require_auth or bool(keys)

    class Handler(BaseHTTPRequestHandler):
        server_version = "warden"
        sys_version = ""
        timeout = 30
        principal = None

        def address_string(self):
            return self.client_address[0] if isinstance(self.client_address, tuple) else "unix"

        def log_message(self, fmt, *args):
            # the path and principal come from the client: escape them so they can't forge log lines
            print(f"{self.address_string()} {_printable(self.principal or '-')} {_printable(self.command or '-')} "
                  f"{_printable(self.path.split('?')[0])} {args[1] if len(args) > 1 else ''}", flush=True)

        def _send(self, code, obj, headers=None):
            data = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _aws_error(self, code, kind, message):
            return self._send(code, {"message": message}, {"x-amzn-ErrorType": kind})

        def _auth(self, proxy_route=False):
            """True when the caller may proceed (sets self.principal)."""
            cert = getattr(self.connection, "getpeercert", lambda: None)()
            if cert:
                subj = dict(x[0] for x in cert.get("subject", ()))
                self.principal = "mtls:" + subj.get("commonName", "client")
                return True
            presented = self.headers.get("X-Warden-Key")
            if not presented and not proxy_route:
                got = self.headers.get("Authorization") or ""
                presented = got[7:].strip() if got.startswith("Bearer ") else None
            kid = keys.check(presented)
            if kid:
                self.principal = kid
                return True
            if not auth_on:
                self.principal = None
                return True
            return False

        def _limited(self):
            wait = limiter.take(self.principal or self.address_string())
            if wait:
                self._send(429, {"error": "rate limited"}, {"Retry-After": str(max(1, round(wait)))})
                return True
            return False

        def _session(self, raw):
            """A client's session id, scoped to the caller when auth is on."""
            if raw is None or raw == "":
                return None
            raw = str(raw)[:200]
            return f"{self.principal}:{raw}" if self.principal else raw

        def _body(self, limit=MAX_BODY):
            if not (self.headers.get("Content-Type") or "").startswith("application/json"):
                self._send(415, {"error": "expected application/json"})
                return None
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            if n < 0:                                  # read(-1) would read until the client hangs up
                self.close_connection = True
                self._send(400, {"error": "bad length"})
                return None
            if n > limit:
                left = min(n, DRAIN_MAX)
                while left > 0:
                    chunk = self.rfile.read(min(left, 65536))
                    if not chunk:
                        break
                    left -= len(chunk)
                self.close_connection = True
                self._send(413, {"error": f"body too large (max {limit // 1024} KiB)"})
                return None
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError
                return body
            except ValueError:
                self._send(400, {"error": "body must be a JSON object"})
                return None

        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/healthz":
                return self._send(200, {"ok": True})
            if path == "/readyz":                      # probes carry no key: they get the status, callers the details
                authed = self._auth()
                if not authed and self._limited():
                    return
                up = backend_up()
                body = {"ok": up is not False}
                if authed:
                    body.update(policy=guard.policy.ref, model_up=up)
                return self._send(200 if up is not False else 503, body)
            if path == "/v1/models":
                if not self._auth(True):
                    if self._limited():
                        return
                    return self._send(401, {"error": "unauthorized"})
                if self._limited():
                    return
                if proxy is None:
                    return self._send(404, {"error": "proxy not configured"})
                try:
                    code, resp = proxy.models(dict(self.headers.items()))
                except ProxyError as e:
                    return self._send(e.code, {"error": {"message": e.message}})
                return self._send(code, resp)
            return self._send(404, {"error": "not found"})

        def do_POST(self):
            path = self.path.split("?")[0]
            proxy_route = path in PROXY_ROUTES
            if not self._auth(proxy_route):
                if self._limited():                    # failed attempts spend the address's tokens
                    return
                if APPLY.match(path):
                    return self._aws_error(403, "AccessDeniedException", "unauthorized")
                return self._send(401, {"error": "unauthorized"})
            if self._limited():
                return
            body = self._body(proxy_max_body if proxy_route else MAX_BODY)
            if body is None:
                return
            try:
                m = APPLY.match(path)
                if m:
                    return self._apply(m.group(1), m.group(2), body)
                if path in ("/v1/check", "/v1/guard"):
                    return self._check(path, body)
                if path == "/v1/tool_call":
                    if not isinstance(body.get("tool"), str):
                        return self._send(400, {"error": "tool is required"})
                    for k in ("task", "description"):
                        if not isinstance(body.get(k), (str, type(None))):
                            return self._send(400, {"error": f"{k} must be a string"})
                    return self._send(200, guard.tool_call(body["tool"], body.get("input") or {},
                                                           self._session(body.get("session")), task=body.get("task"),
                                                           description=body.get("description")))
                if path == "/v1/taint/clear":
                    session = self._session(body.get("session"))
                    if not session:
                        return self._send(400, {"error": "session is required"})
                    return self._send(200, {"cleared": guard.clear_taint(session)})
                if proxy_route:
                    want, api = PROXY_ROUTES[path]
                    if proxy is None or proxy.flavor != want:
                        return self._send(404, {"error": "proxy not configured for this API"})
                    return self._proxy(body, api)
            except Exception as e:                 # noqa: BLE001 - keep serving; never echo the text
                print(f"warden serve: {type(e).__name__} on {path}", file=sys.stderr, flush=True)
                return self._send(500, {"error": "guard failed"})
            return self._send(404, {"error": "not found"})

        def _check(self, path, body):
            text = body.get("text")
            if not isinstance(text, str) or not text.strip():
                return self._send(400, {"error": "text is required"})
            boundary = body.get("boundary", "prompt")
            boundary = BOUNDARY_ALIASES.get(boundary, boundary)
            if boundary not in BOUNDARIES:
                return self._send(400, {"error": f"boundary must be one of {list(BOUNDARIES)}"})
            context = body.get("context")
            if context is not None and not isinstance(context, dict):
                return self._send(400, {"error": "context must be an object"})
            use_model = body.get("model", True)
            if not isinstance(use_model, bool):
                return self._send(400, {"error": "model must be true or false"})
            try:
                res = guard.result(text, boundary, context, use_model=use_model)
            except InputError as e:                # a bad tag_suffix; never other errors (they may hold text)
                return self._send(400, {"error": str(e)})
            session = self._session((context or {}).get("session"))
            if boundary == "content" and session:
                guard.note_content(res, text, session)               # flagged content taints the session
            return self._send(200, check_result(res) if path == "/v1/check" else public_result(res))

        def _apply(self, gid, version, body):
            g = policies.get(gid)
            if g is None:
                return self._aws_error(404, "ResourceNotFoundException", f"no guardrail {gid!r}")
            if version not in ("DRAFT", str(g.policy.version)):
                return self._aws_error(404, "ResourceNotFoundException", f"guardrail {gid!r} has no version {version!r}")
            try:
                return self._send(200, bedrock.apply(g, body))
            except bedrock.BedrockError as e:
                return self._aws_error(e.code, e.kind, e.message)

        def _proxy(self, body, api):
            try:
                code, resp, stream, sid = proxy.handle(body, dict(self.headers.items()), self.principal, api)
            except ProxyError as e:
                return self._send(e.code, {"error": {"message": e.message}})
            echo = {"X-Warden-Session": re.sub(r"[^\x20-\x7e]", "", sid)}       # printable ASCII only
            if not stream or code != 200:
                return self._send(code, resp, echo)
            opts = body.get("stream_options")
            chunks = list(proxy.sse(resp, isinstance(opts, dict) and bool(opts.get("include_usage")), api))
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("X-Warden-Session", echo["X-Warden-Session"])
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            for chunk in chunks:                       # rendered first: a failure is a 500, not half a stream
                self.wfile.write(chunk)
            self.wfile.flush()
            self.close_connection = True

    return Handler


def _tls_wrap(srv, cert, key, client_ca=None):
    """TLS 1.2+ on a server's socket. The handshake runs on first read, in the connection's thread under
    Handler.timeout, so a client that never finishes it can't stall accept()."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    if client_ca:
        ctx.load_verify_locations(client_ca)
        ctx.verify_mode = ssl.CERT_REQUIRED
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True, do_handshake_on_connect=False)


class _Bounded:
    """At most `max_connections` requests in flight; a connection past that is closed unanswered (answering a TLS
    client would mean a handshake on the accept thread)."""
    daemon_threads = True
    max_connections = MAX_CONNECTIONS

    def process_request(self, request, client_address):
        sem = self.__dict__.setdefault("_slots", threading.BoundedSemaphore(self.max_connections))
        if not sem.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class _TCPServer(_Bounded, ThreadingHTTPServer):
    pass


class _UnixServer(_Bounded, socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    pass


def serve(host="127.0.0.1", port=8750, unix=None, policy=None, keys_file=None, token_file=None, tls_cert=None,
          tls_key=None, client_ca=None, rate=20.0, burst=40, proxy_url=None, proxy_flavor="openai",
          proxy_key_env=None, proxy_on_ask="deny", proxy_check_system=False, proxy_check_tools="rules",
          proxy_max_body=MAX_PROXY_BODY, max_connections=MAX_CONNECTIONS):
    guard = Guard.from_policy(policy)
    keys = Keys.load(keys_file, token_file)
    mtls = bool(client_ca)
    if unix is None:
        cls = bind_class(host)
        if cls == "invalid":
            raise SystemExit(f"warden: refusing to bind {host}: not a usable address")
        if cls != "loopback" and not (keys or mtls):
            raise SystemExit(f"warden: {host} is not loopback: give --keys, --token-file or --client-ca")
        if cls == "public" and not tls_cert:
            raise SystemExit(f"warden: {host} is a public address: serve TLS (--tls-cert, --tls-key)")
    px = Proxy(guard, proxy_url, proxy_flavor, proxy_key_env, on_ask=proxy_on_ask,
               check_system=proxy_check_system, check_tools=proxy_check_tools) if proxy_url else None
    handler = make_handler(guard, keys, RateLimit(rate, burst), px, proxy_max_body=proxy_max_body)
    telemetry.set_source("serve")
    if unix:
        path = Path(unix)
        if path.exists() and stat.S_ISSOCK(path.stat().st_mode):
            path.unlink()
        old = os.umask(0o177)
        try:
            srv = _UnixServer(str(path), handler)
        finally:
            os.umask(old)
        where = f"unix:{path}"
    else:
        srv = _TCPServer((host, port), handler)
        if tls_cert:
            _tls_wrap(srv, tls_cert, tls_key, client_ca)
        where = f"{'https' if tls_cert else 'http'}://{host}:{port}"
    srv.max_connections = max_connections              # read when the first connection arrives
    print(f"warden serve on {where} · policy {guard.policy.name} v{guard.policy.version}"
          f"{' · auth on' if keys or mtls else ''}{' · proxy → ' + proxy_url if proxy_url else ''}", flush=True)
    import signal

    def _stop(signum, frame):                          # PID 1 in a container ignores SIGTERM without a handler
        threading.Thread(target=srv.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, _stop)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
