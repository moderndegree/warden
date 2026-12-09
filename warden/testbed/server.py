"""warden test bed: a local policy playground. UI + JSON API for the guard.

  warden testbed [--host 127.0.0.1] [--port 8740] [--token-file PATH]

Inspects only; nothing is executed or forwarded. Binds loopback by default. The only other bind is one private or
VPN (100.64.0.0/10) address (never 0.0.0.0), and it needs a token file: every /api/ call must then carry
`Authorization: Bearer <token>`, and requests must be addressed to that address (DNS-rebinding guard). The page
picks the token up once from the URL fragment (`/#token=…`), which browsers never send to the server.
"""
import hmac
import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .. import __version__, backends, config, feedback
from ..guard import BOUNDARIES, guard_events, inspect
from ..server import load_token, private_bind

STATIC = Path(__file__).resolve().parent / "static"
SAMPLES = Path(__file__).resolve().parents[2] / "evals" / "samples.json"
MAX_BODY = 512 * 1024          # bytes; larger bodies are rejected before parsing
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
                               "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; "
                               "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
LOOPBACK = ("127.0.0.1", "localhost", "::1")


class Handler(BaseHTTPRequestHandler):
    server_version = "warden-testbed"
    sys_version = ""
    token = None                 # set by serve() for non-loopback binds

    def _authorized(self):
        if self.token is None:
            return True
        got = self.headers.get("Authorization") or ""
        presented = got[7:].strip() if got.startswith("Bearer ") else ""
        return len(presented) == len(self.token) and hmac.compare_digest(presented, self.token)

    def log_message(self, fmt, *args):     # never log request bodies; method + path only
        print(f"{self.address_string()} {self.command} {self.path.split('?')[0]} {args[1] if len(args) > 1 else ''}")

    def _send(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith(("text/", "application/j")) else ""))
        self.send_header("Content-Length", str(len(data)))
        for k, v in HEADERS.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _stream(self, events):
        """NDJSON: one event per line, flushed as it happens. HTTP/1.0 + close ends the body."""
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
        for k, v in HEADERS.items():
            self.send_header(k, v)
        self.end_headers()
        try:
            for ev in events:
                self.wfile.write(json.dumps(ev).encode() + b"\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass        # the page navigated away mid-stream

    def _host_ok(self):
        # DNS-rebinding guard: answer only requests addressed to a loopback name or the bound address itself.
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        return host in LOOPBACK or host == self.server.server_address[0]

    def _origin_ok(self):
        # CSRF guard: browsers send Origin on cross-site POSTs; accept only our own.
        origin = self.headers.get("Origin")
        return origin is None or origin == f"http://{self.headers.get('Host')}"

    def _body(self):
        """Validate a POST and return the JSON body, or send an error and return None."""
        if not self._host_ok() or not self._origin_ok():
            return self._send(403, {"error": "forbidden"})
        if not self._authorized():
            return self._send(401, {"error": "token required"})
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return self._send(415, {"error": "expected application/json"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if n < 0:                                      # read(-1) would read until the client hangs up
            self.close_connection = True
            return self._send(400, {"error": "bad length"})
        if n > MAX_BODY:
            return self._send(413, {"error": f"body too large (max {MAX_BODY // 1024} KiB)"})
        try:
            body = json.loads(self.rfile.read(n))
        except ValueError:
            body = None
        if not isinstance(body, dict):
            return self._send(400, {"error": "body must be a JSON object"})
        return body

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, {"error": "bad host"})
        path = self.path.split("?")[0]
        if path.startswith("/api/") and not self._authorized():
            return self._send(401, {"error": "token required"})
        if path == "/api/health":
            g = config.load("guard.json")
            dm = g["decision_model"]
            if dm.get("backend") == "rules_only":
                up = None                                        # none configured: the rules-only profile
            else:
                try:
                    up = backends.make(dm, network=g.get("network")).health()
                except backends.DecisionError:
                    up = False
            return self._send(200, {"warden": __version__, "config_dir": str(config.config_dir()),
                                    "decision_model": dm.get("model") or backends.describe(dm),
                                    "decision_model_up": up})
        if path == "/api/guard/config":
            return self._send(200, config.load("guard.json"))
        if path == "/api/samples":     # dev samples live in the repo; an installed copy may not have them
            return self._send(200, json.loads(SAMPLES.read_text()) if SAMPLES.is_file() else [])
        if path == "/api/feedback/stats":
            return self._send(200, feedback.stats())
        name = "index.html" if path == "/" else path.lstrip("/")
        f = (STATIC / name).resolve()
        if STATIC not in f.parents or not f.is_file():     # no path traversal
            return self._send(404, {"error": "not found"})
        self._send(200, f.read_bytes(), mimetypes.guess_type(f.name)[0] or "application/octet-stream")

    def do_POST(self):
        path = self.path.split("?")[0]
        routes = {"/api/guard", "/api/guard/stream", "/api/feedback"}
        if path not in routes:
            return self._send(404, {"error": "not found"})
        body = self._body()
        if body is None:
            return
        try:
            if path in ("/api/guard", "/api/guard/stream"):
                text = body.get("text")
                if not isinstance(text, str) or not text.strip():
                    return self._send(400, {"error": "text is required"})
                boundary = body.get("boundary", "prompt")
                boundary = {"input": "prompt"}.get(boundary, boundary)
                if boundary not in BOUNDARIES:
                    return self._send(400, {"error": f"boundary must be one of {BOUNDARIES}"})
                if path == "/api/guard":
                    return self._send(200, inspect(text, boundary, use_model=not body.get("no_model")))
                return self._stream(guard_events(text, boundary, use_model=not body.get("no_model")))
            if path == "/api/feedback":
                rec = feedback.append(body.get("boundary", "prompt"), str(body.get("text", "")), body.get("got"),
                                      body.get("expected"), body.get("score"), body.get("findings") or [],
                                      str(body.get("note", "")))
                return self._send(200, {"ok": True, "correct": rec["correct"], "stats": feedback.stats()})
        except ValueError as e:
            return self._send(400, {"error": str(e)})


def make_handler(token=None):
    return type("TokenHandler", (Handler,), {"token": token})


def serve(host="127.0.0.1", port=8740, token_file=None):
    token = None
    if host not in LOOPBACK:
        if not private_bind(host):                     # never 0.0.0.0: plain http would carry the token everywhere
            raise SystemExit(f"refusing to bind {host}: use loopback, or one private address.")
        if not token_file:
            raise SystemExit(f"refusing to bind {host} without a token: pass --token-file PATH (mode 0600). "
                             "Loopback (the default) needs none.")
        token = load_token(token_file)
    srv = ThreadingHTTPServer((host, port), make_handler(token))
    where = f"http://{host}:{port}/" + ("#token=<the token in " + str(token_file) + ">" if token else "")
    print(f"warden test bed on {where}  (config: {config.config_dir()})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
