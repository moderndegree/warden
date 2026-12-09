"""Guarding proxy for OpenAI-compatible (/v1/chat/completions) and Anthropic-compatible (/v1/messages) APIs.

    request ──► prompt check (last user turn) + content check (tool results since the last assistant turn)
            ──► upstream (masked text, if the policy masks) ──► output check (the reply) ──► client

- A blocked request never reaches the upstream: the client gets a normal-looking reply whose text is the
  boundary's blocked_message (OpenAI finish_reason "content_filter"; Anthropic stop_reason "refusal").
- Masked text (redact) replaces the original in the request sent upstream and in the reply sent back.
- Streaming is **buffered**: warden asks the upstream for the whole reply, checks it, then streams it to the client
  as server-sent events. Nothing unchecked reaches the client; the cost is time-to-first-token. (An incremental
  mode would have to release text before the check finishes; warden doesn't offer one.)
- Upstream credentials: the client's own Authorization / x-api-key headers are forwarded unless the proxy is
  configured with `api_key_env`, in which case that key is used. The upstream URL must pass the policy's network
  allowlist like any other endpoint.
- Every result includes a `warden` key (status per check); clients that don't know it ignore it.
"""
import json
import os
import time
import urllib.error
import uuid

from .. import net
from ..backends import endpoint_allowed

FORWARD = ("authorization", "x-api-key", "anthropic-version", "anthropic-beta", "openai-organization")


def _json_or_text(v):
    if isinstance(v, str):
        try:
            return json.loads(v)
        except ValueError:
            return v
    return v


class ProxyError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code, self.message = code, message


def _text_of(content):
    """(text, setter) for an OpenAI or Anthropic message content (string or list of blocks)."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(b.get("text", "") for b in content if isinstance(b, dict) and b.get("type") == "text")
    return ""


def _set_text(msg, new):
    c = msg.get("content")
    if isinstance(c, str):
        msg["content"] = new
    elif isinstance(c, list):
        texts = [b for b in c if isinstance(b, dict) and b.get("type") == "text"]
        if texts:
            texts[0]["text"] = new
            for b in texts[1:]:
                b["text"] = ""


class Proxy:
    def __init__(self, guard, upstream, flavor, api_key_env=None, timeout=300):
        if flavor not in ("openai", "anthropic"):
            raise ValueError("proxy flavor must be openai or anthropic")
        ok, why = endpoint_allowed(upstream, guard.policy.network)
        if not ok:
            raise ValueError(f"refusing proxy upstream: {why}")
        self.guard, self.flavor, self.timeout = guard, flavor, timeout
        base = upstream.rstrip("/")
        self.url = base + ("/chat/completions" if flavor == "openai" else "/messages")
        self.models_url = base + "/models"           # model discovery passes through unchecked: no user text
        self.key = os.environ.get(api_key_env, "") if api_key_env else ""
        if api_key_env and not self.key:
            raise ValueError(f"proxy api_key_env {api_key_env} is not set")

    # ---- checks -----------------------------------------------------------------------------------------------
    def _inbound(self, body):
        """Check the request; returns (blocked_result or None, statuses). Masks in place."""
        msgs = body.get("messages") or []
        statuses = []
        last_assistant = max((i for i, m in enumerate(msgs) if m.get("role") == "assistant"), default=-1)
        targets = []
        for i, m in enumerate(msgs):
            if i <= last_assistant:
                continue
            role = m.get("role")
            if role == "tool":                                   # OpenAI tool result
                targets.append((m, "content", _text_of(m.get("content"))))
            elif role == "user" and isinstance(m.get("content"), list) and any(
                    isinstance(b, dict) and b.get("type") == "tool_result" for b in m["content"]):
                for b in m["content"]:                           # Anthropic tool results
                    if isinstance(b, dict) and b.get("type") == "tool_result":
                        targets.append((b, "content", _text_of(b.get("content"))))
                if _text_of(m["content"]).strip():
                    targets.append((m, "prompt", _text_of(m["content"])))
            elif role == "user":
                targets.append((m, "prompt", _text_of(m.get("content"))))
        for msg, boundary, text in targets:
            if not text.strip():
                continue
            r = self.guard.result(text, boundary)
            statuses.append({"boundary": boundary, "status": r["verdict"]})
            if r["verdict"] == "block" or (boundary == "content" and r["verdict"] == "review"
                                           and r["action"] in ("quarantine", "refuse")):
                return r, statuses
            if r.get("redactions"):
                _set_text(msg, r["redacted"])
        return None, statuses

    def _query(self, body):
        for m in reversed(body.get("messages") or []):
            if m.get("role") == "user" and _text_of(m.get("content")).strip():
                return _text_of(m["content"])
        return None

    # ---- upstream ---------------------------------------------------------------------------------------------
    def models(self, headers):
        """GET /v1/models from the upstream, so clients that list models first (Open WebUI, Nod, ...) can connect."""
        return self._call(None, headers, self.models_url)

    def _call(self, body, headers, url=None):
        h = {"Content-Type": "application/json"} if body is not None else {}
        for k, v in headers.items():
            if k.lower() in FORWARD:
                h[k] = v
        if self.key:
            h.pop("Authorization", None)
            h.pop("authorization", None)
            h.pop("x-api-key", None)
            if self.flavor == "openai":
                h["Authorization"] = f"Bearer {self.key}"
            else:
                h["x-api-key"] = self.key
        try:
            return net.request_json(url or self.url, body, h, self.timeout)
        except urllib.error.HTTPError as e:      # the upstream's own error (or a redirect, which isn't followed)
            if 300 <= e.code < 400:
                raise ProxyError(502, f"upstream redirected ({e.code}); redirects aren't followed") from e
            return e.code, net.error_json(e) or {"error": {"message": f"upstream said {e.code}"}}
        except (OSError, ValueError) as e:
            raise ProxyError(502, f"upstream unreachable or invalid: {type(e).__name__}") from e

    # ---- shaping ----------------------------------------------------------------------------------------------
    def _refusal(self, body, message, statuses):
        model = body.get("model", "")
        if self.flavor == "openai":
            return {"id": f"chatcmpl-warden-{uuid.uuid4().hex[:12]}", "object": "chat.completion",
                    "created": int(time.time()), "model": model,
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": message},
                                 "finish_reason": "content_filter"}],
                    "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}, "warden": statuses}
        return {"id": f"msg_warden_{uuid.uuid4().hex[:12]}", "type": "message", "role": "assistant", "model": model,
                "content": [{"type": "text", "text": message}], "stop_reason": "refusal", "stop_sequence": None,
                "usage": {"input_tokens": 0, "output_tokens": 0}, "warden": statuses}

    def handle(self, body, headers):
        """Returns (status, response dict, stream: bool)."""
        if not isinstance(body.get("messages"), list):
            raise ProxyError(400, "messages must be an array")
        stream = bool(body.get("stream"))
        blocked, statuses = self._inbound(body)
        if blocked:
            msg = blocked.get("blocked_message") or "Blocked by guardrail."
            return 200, self._refusal(body, msg, statuses), stream
        up = dict(body)
        up.pop("stream", None)
        up.pop("stream_options", None)
        code, resp = self._call(up, headers)
        if code != 200:
            return code, resp, False
        query = self._query(body)
        if self.flavor == "openai":
            for ch in resp.get("choices") or []:
                m = ch.get("message") or {}
                if isinstance(m.get("content"), str) and m["content"].strip():
                    r = self.guard.result(m["content"], "output", {"query": query} if query else None)
                    statuses.append({"boundary": "output", "status": r["verdict"]})
                    if r["verdict"] == "block":
                        m["content"] = r.get("blocked_message") or "Blocked by guardrail."
                        m.pop("tool_calls", None)
                        ch["finish_reason"] = "content_filter"
                    elif r.get("redactions"):
                        m["content"] = r["redacted"]
        else:
            blocks = [b for b in resp.get("content") or [] if b.get("type") == "text"]
            text = "\n".join(b["text"] for b in blocks)
            if text.strip():
                r = self.guard.result(text, "output", {"query": query} if query else None)
                statuses.append({"boundary": "output", "status": r["verdict"]})
                if r["verdict"] == "block":
                    resp["content"] = [{"type": "text", "text": r.get("blocked_message") or "Blocked by guardrail."}]
                    resp["stop_reason"] = "refusal"
                elif r.get("redactions") and blocks:
                    blocks[0]["text"] = r["redacted"]
                    for b in blocks[1:]:
                        b["text"] = ""
        self._check_tool_calls(resp, statuses)
        resp["warden"] = statuses
        return 200, resp, stream

    def _check_tool_calls(self, resp, statuses):
        """Tool calls in the reply go through the tool_call boundary; a denied one replaces the reply."""
        if self.flavor == "openai":
            calls = [(ch, tc.get("function") or {}) for ch in resp.get("choices") or []
                     for tc in (ch.get("message") or {}).get("tool_calls") or []]
            calls = [(ch, f.get("name") or "", _json_or_text(f.get("arguments"))) for ch, f in calls]
        else:
            calls = [(None, b.get("name") or "", b.get("input")) for b in resp.get("content") or []
                     if isinstance(b, dict) and b.get("type") == "tool_use"]
        for ch, name, args in calls:
            d = self.guard.tool_call(name, args if args is not None else {})
            statuses.append({"boundary": "tool_call", "status": d["decision"]})
            if d["decision"] != "deny":
                continue
            msg = "Blocked by guardrail: a tool call in the reply was denied."
            if self.flavor == "openai":
                m = ch.setdefault("message", {})
                m["content"] = msg
                m.pop("tool_calls", None)
                ch["finish_reason"] = "content_filter"
            else:
                resp["content"] = [{"type": "text", "text": msg}]
                resp["stop_reason"] = "refusal"
                return

    # ---- server-sent events (buffered) ------------------------------------------------------------------------
    def sse(self, resp):
        """The checked reply as a sequence of SSE byte strings."""
        ev = lambda obj, name=None: ((f"event: {name}\n" if name else "") + f"data: {json.dumps(obj)}\n\n").encode()
        if self.flavor == "openai":
            base = {"id": resp.get("id"), "object": "chat.completion.chunk", "created": resp.get("created"),
                    "model": resp.get("model")}
            for ch in resp.get("choices") or []:
                m = ch.get("message") or {}
                delta = {"role": "assistant", "content": m.get("content") or ""}
                if m.get("tool_calls"):
                    delta["tool_calls"] = [{**tc, "index": i} for i, tc in enumerate(m["tool_calls"])]
                yield ev({**base, "choices": [{"index": ch.get("index", 0), "delta": delta, "finish_reason": None}]})
                yield ev({**base, "choices": [{"index": ch.get("index", 0), "delta": {},
                                               "finish_reason": ch.get("finish_reason")}],
                          "warden": resp.get("warden")})
            yield b"data: [DONE]\n\n"
            return
        start = {k: v for k, v in resp.items() if k not in ("content", "stop_reason", "stop_sequence", "warden")}
        yield ev({"type": "message_start", "message": {**start, "content": [], "stop_reason": None,
                                                        "stop_sequence": None}}, "message_start")
        for i, b in enumerate(resp.get("content") or []):
            if b.get("type") == "text":
                yield ev({"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}},
                         "content_block_start")
                yield ev({"type": "content_block_delta", "index": i, "delta": {"type": "text_delta", "text": b["text"]}},
                         "content_block_delta")
            elif b.get("type") == "tool_use":
                yield ev({"type": "content_block_start", "index": i,
                          "content_block": {"type": "tool_use", "id": b.get("id"), "name": b.get("name"), "input": {}}},
                         "content_block_start")
                yield ev({"type": "content_block_delta", "index": i,
                          "delta": {"type": "input_json_delta", "partial_json": json.dumps(b.get("input", {}))}},
                         "content_block_delta")
            else:
                continue
            yield ev({"type": "content_block_stop", "index": i}, "content_block_stop")
        yield ev({"type": "message_delta", "delta": {"stop_reason": resp.get("stop_reason"),
                                                     "stop_sequence": resp.get("stop_sequence")},
                  "usage": {"output_tokens": (resp.get("usage") or {}).get("output_tokens", 0)},
                  "warden": resp.get("warden")}, "message_delta")
        yield ev({"type": "message_stop"}, "message_stop")
