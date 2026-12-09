"""The one way warden talks to a network endpoint (models, embeddings, the proxy upstream).

- http(s) only;
- redirects are never followed: a 3xx is an error, so an allowed endpoint can't send warden (and its API key header)
  to a host `network.allow` doesn't list;
- responses are read up to MAX_RESPONSE bytes, so a misbehaving endpoint can't exhaust memory.

Callers check `backends.endpoint_allowed` when they're configured; this module enforces the transport rules.
Errors are urllib's: HTTPError (the server answered, non-2xx or a redirect), URLError/OSError/TimeoutError (no
answer), ValueError (not JSON, or too large).
"""
import json
import urllib.error
import urllib.request
from urllib.parse import urlsplit

MAX_RESPONSE = 8 << 20


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None                                    # urllib then raises HTTPError(code)


_opener = urllib.request.build_opener(_NoRedirect)


def bearer(key):
    return {"Authorization": f"Bearer {key}"} if key else {}


def _read(r):
    raw = r.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE:
        raise ValueError(f"response over {MAX_RESPONSE} bytes")
    return json.loads(raw) if raw.strip() else {}


def request_json(url, body=None, headers=None, timeout=10):
    """POST `body` as JSON (GET when body is None); returns (status, parsed JSON)."""
    if urlsplit(url).scheme not in ("http", "https"):
        raise ValueError(f"not an http(s) URL: {url!r}")
    data = None if body is None else json.dumps(body).encode()
    h = {"Accept": "application/json", **({"Content-Type": "application/json"} if data else {}), **(headers or {})}
    req = urllib.request.Request(url, data=data, headers=h, method="GET" if data is None else "POST")  # noqa: S310 - scheme checked above
    with _opener.open(req, timeout=timeout) as r:
        return r.status, _read(r)


def error_json(e):
    """The JSON body of an HTTPError (capped), or None."""
    try:
        with e:
            return _read(e)
    except (ValueError, OSError):
        return None
