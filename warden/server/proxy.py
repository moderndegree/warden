"""Guarding proxy for OpenAI-compatible (/v1/chat/completions, /v1/responses: server/responses.py) and
Anthropic-compatible (/v1/messages) APIs.

    request ──► prompt check (the person's text) + content check (tool results and documents)
                 since the last assistant turn; flagged content taints the conversation's session
            ──► upstream (masked text, if the policy masks)
            ──► output check (the reply, and any reasoning/thinking text) + tool_call check (each tool call in the
                 reply, with the session's taint) ──► client

- A blocked request never reaches the upstream: the client gets a normal-looking reply whose text is the
  boundary's blocked_message (OpenAI finish_reason "content_filter"; Anthropic stop_reason "refusal").
- **Session:** the `X-Warden-Session` header names the conversation. Without it, the session is a hash of the
  conversation's first user message and its system prompt's first line (without digits), which clients resend on
  every turn. Every reply carries the session id in an
  `X-Warden-Session` header, so a person can clear it (`warden taint clear`, `/v1/taint/clear`). With auth on,
  sessions are scoped to the caller. A tool result or document that is flagged taints the session, so later tool
  calls in the model's replies are judged with it (core/toolcall.py): a call that repeats a URL, address or
  command from the flagged content is denied.
- **Tool calls in a reply:** `deny` replaces the reply with a refusal. `ask` does too by default (`on_ask="deny"`),
  since nobody is there to ask; `on_ask="allow"` lets it through, marked in the `warden` statuses.
- **System prompts** (`system`/`developer` messages, Anthropic's `system`) are the application's own and aren't
  checked unless `check_system` is on; turn it on when an application puts retrieved text there. They are checked as
  `content`.
- Masked text (redact) replaces the original in the request sent upstream and in the reply sent back.
- Streaming is **buffered**: warden asks the upstream for the whole reply, checks it, then streams it to the client
  as server-sent events. Nothing unchecked reaches the client; the cost is time-to-first-token.
- **Reasoning:** OpenAI-style `reasoning_content`/`reasoning` is checked at the output boundary and masked or removed.
  Anthropic `thinking` blocks are signed and the API rejects a changed one, so a thinking block that would be masked
  or blocked is removed, and if the reply also calls a tool (the API needs the block back unchanged to continue) the
  whole reply is refused.
- **Server tools** (Anthropic web fetch/search, code execution, MCP connector): the API runs them itself, so warden
  can't stop the call. Their result blocks are checked as `content` (taint, like a tool result) and as `output`
  (they reach the client). They aren't edited (documents, signed parts): a reply whose results would be blocked,
  or carry a named credential, is refused.
- A reply whose shape warden can't read where it checks (choices, messages, tool calls, content blocks) is refused
  with 502 rather than passed on unchecked.
- **Tool definitions** (the request's `tools`: names, descriptions, parameter schemas) are checked as `content`,
  each on its own, because an MCP server or plugin can hide instructions in them ("tool poisoning"). A flagged
  definition taints the session; a blocked one refuses the request. `check_tools`: "rules" (default: rules only,
  since clients resend every definition on every turn), "full" (the model too), or "off". Verdicts are cached by
  content hash, so an unchanged definition costs nothing after the first turn. Responses `mcp_list_tools` items
  (definitions the API fetched from an MCP server itself) are checked like other server-run results.
- Not checked: images, audio and binary documents (PDF); only their text parts are. Upstream error bodies are
  passed through.
- Upstream credentials: the client's own Authorization / x-api-key headers are forwarded unless the proxy is
  configured with `api_key_env`, in which case that key is used. The upstream URL must pass the policy's network
  allowlist like any other endpoint.
- Every result includes a `warden` key (status per check); clients that don't know it ignore it.
"""
import hashlib
import json
import os
import re
import threading
import time
from collections import OrderedDict
import urllib.error
import uuid

from .. import net
from ..backends import endpoint_allowed

FORWARD = ("authorization", "x-api-key", "anthropic-version", "anthropic-beta", "openai-organization")
SESSION_HEADER = "x-warden-session"
MAX_SESSION = 200
REFUSED_TOOL = "Blocked by guardrail: a tool call in the reply was {}."
TOOL_USE = ("tool_use", "server_tool_use", "mcp_tool_use")
TEXT_TYPES = ("text", "input_text", "output_text")      # Chat Completions/Messages, and Responses parts


class ProxyError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code, self.message = code, message


def _malformed(what):
    return ProxyError(502, f"upstream reply has an unexpected shape ({what}); not passed on unchecked")


TOOL_CHECKS = ("rules", "full", "off")
SCHEMA_KEYS = ("description", "title", "default", "enum", "examples", "const")
SCHEMA_DEPTH = 10
MAX_CACHED_TOOLS = 4096


def _schema_strings(v, depth=0):
    """The text a parameter schema carries: property names and the strings under SCHEMA_KEYS, at any depth. Past
    SCHEMA_DEPTH the rest is taken whole, as JSON, so nothing is skipped."""
    if depth > SCHEMA_DEPTH:
        return [json.dumps(v, ensure_ascii=False, default=str)]
    if isinstance(v, str):
        return [v]
    if isinstance(v, list):
        return [t for x in v for t in _schema_strings(x, depth + 1)]
    if not isinstance(v, dict):
        return []
    out = []
    for k, x in v.items():
        if k in SCHEMA_KEYS:
            out += _schema_strings(x, depth + 1) if isinstance(x, (str, list, dict)) else []
        elif isinstance(x, (dict, list)):
            if k == "properties" and isinstance(x, dict):
                out += [str(name) for name in x]
            out += _schema_strings(x, depth + 1)
    return out


def tool_definitions(tools):
    """(name, text) for each tool a request defines: Chat Completions ({type: function, function: {...}}, custom
    tools), Responses (flat) and Messages ({name, description, input_schema}). The text is the name, the description
    and the schema's strings."""
    if tools is None:
        return []
    if not isinstance(tools, list):
        raise ValueError("tools must be an array")
    out = []
    for t in tools:
        if not isinstance(t, dict):
            continue
        d = next((t[k] for k in ("function", "custom") if isinstance(t.get(k), dict)), t)
        name = str(d.get("name") or t.get("server_label") or t.get("type") or "")
        parts = [name] + ([d["description"]] if isinstance(d.get("description"), str) else [])
        for key in ("parameters", "input_schema", "format"):
            parts += _schema_strings(d.get(key))
        out.append((name[:100], "\n".join(p for p in parts if p.strip())))
    return out


RESULT_KEYS = ("text", "content", "source", "data", "stdout", "stderr", "title", "url")


def _strings(v, depth=0, keys=RESULT_KEYS):
    """The text a server-tool result carries: strings under the keys above, nested (bounded). Base64 sources
    (PDFs, images) aren't text and are skipped."""
    if depth > 6:
        return []
    if isinstance(v, str):
        return [v]
    if isinstance(v, list):
        return [t for x in v[:200] for t in _strings(x, depth + 1, keys)]
    if isinstance(v, dict) and v.get("type") != "base64":
        return [t for k in keys if k in v for t in _strings(v[k], depth + 1, keys)]
    return []


def _json_or_text(v):
    if isinstance(v, str):
        try:
            return json.loads(v)
        except ValueError:
            return v
    return v


def _text_of(content, kinds=TEXT_TYPES):
    """The text of a message content: a string, or the text parts of a list."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(b["text"] for b in content
                         if isinstance(b, dict) and b.get("type") in kinds and isinstance(b.get("text"), str))
    return ""


def _set_text(holder, key, new):
    """Replace the text at holder[key] (a string, or a list whose text blocks are merged into the first)."""
    c = holder.get(key)
    if isinstance(c, str):
        holder[key] = new
    elif isinstance(c, list):
        texts = [b for b in c if isinstance(b, dict) and b.get("type") in TEXT_TYPES]
        if texts:
            texts[0]["text"] = new
            for b in texts[1:]:
                b["text"] = ""


def _document_text(block):
    """(holder, key) of an Anthropic document block's plain text, or None for binary sources."""
    src = block.get("source")
    if isinstance(src, dict) and src.get("type") == "text" and isinstance(src.get("data"), str):
        return src, "data"
    if isinstance(src, dict) and src.get("type") == "content" and isinstance(src.get("content"), (list, str)):
        return src, "content"
    return None


_DIGITS = re.compile(r"\d+")


def _first_line(system):
    """The stable part of a system prompt: its first non-empty line, without digits (a date, a counter). The rest
    (dates, memories, git status, retrieved context) can change mid-conversation."""
    line = next((ln.strip() for ln in system.splitlines() if ln.strip()), "")
    return _DIGITS.sub("", line)[:200]


def conversation_id(*opening):
    return "conv-" + hashlib.sha256(json.dumps(opening).encode("utf-8", "surrogatepass")).hexdigest()[:32]


def _header(headers, name):
    return next((v for k, v in headers.items() if k.lower() == name), None)


class Proxy:
    def __init__(self, guard, upstream, flavor, api_key_env=None, timeout=300, on_ask="deny", check_system=False,
                 check_tools="rules"):
        if flavor not in ("openai", "anthropic"):
            raise ValueError("proxy flavor must be openai or anthropic")
        if on_ask not in ("deny", "allow"):
            raise ValueError("proxy on_ask must be deny or allow")
        if check_tools not in TOOL_CHECKS:
            raise ValueError("proxy check_tools must be rules, full or off")
        ok, why = endpoint_allowed(upstream, guard.policy.network)
        if not ok:
            raise ValueError(f"refusing proxy upstream: {why}")
        self.guard, self.flavor, self.timeout = guard, flavor, timeout
        self.on_ask, self.check_system, self.check_tools = on_ask, check_system, check_tools
        self._tool_cache, self._tool_lock = OrderedDict(), threading.Lock()
        base = upstream.rstrip("/")
        self.url = base + ("/chat/completions" if flavor == "openai" else "/messages")
        self.models_url = base + "/models"           # model discovery passes through unchecked: no user text
        self.responses_url = base + "/responses"
        if flavor == "openai":
            from .responses import Responses           # imports this module: loaded here, not at the top
            self.responses = Responses(self)
        else:
            self.responses = None
        self.key = os.environ.get(api_key_env, "") if api_key_env else ""
        if api_key_env and not self.key:
            raise ValueError(f"proxy api_key_env {api_key_env} is not set")

    # ---- session ----------------------------------------------------------------------------------------------
    def session(self, body, headers, api=None):
        """The conversation's taint session id (before scoping to the caller): X-Warden-Session, else a hash of what
        opens the conversation, which clients resend on every turn: the first user message, and the system prompt's
        first line without digits. The model and the rest of the system prompt can change mid-conversation; taint
        must not. Conversations that open identically share a session: send X-Warden-Session to keep them apart."""
        sid = (_header(headers, SESSION_HEADER) or "").strip()[:MAX_SESSION]
        if api == "responses":
            return self.responses.session(body, sid)
        if not sid:
            msgs = [m for m in body.get("messages") or [] if isinstance(m, dict)]
            first = next((_text_of(m.get("content")) for m in msgs if m.get("role") == "user"), "")
            system = _text_of(body.get("system")) or next(
                (_text_of(m.get("content")) for m in msgs if m.get("role") in ("system", "developer")), "")
            sid = conversation_id(self.flavor, first, _first_line(system))
        return sid

    # ---- checks -----------------------------------------------------------------------------------------------
    def _targets(self, body):
        """(boundary, holder, key) for every text the request carries that warden checks."""
        msgs = [m for m in body.get("messages") or [] if isinstance(m, dict)]
        out = []
        if self.check_system:
            if body.get("system"):
                out.append(("content", body, "system"))
            out += [("content", m, "content") for m in msgs if m.get("role") in ("system", "developer")]
        last_assistant = max((i for i, m in enumerate(msgs) if m.get("role") == "assistant"), default=-1)
        for m in msgs[last_assistant + 1:]:
            role, content = m.get("role"), m.get("content")
            if role == "tool":                                   # OpenAI tool result
                out.append(("content", m, "content"))
            elif role == "user" and isinstance(content, list):   # Anthropic blocks (and OpenAI content parts)
                for b in content:
                    if not isinstance(b, dict):
                        continue
                    if b.get("type") == "tool_result":
                        out.append(("content", b, "content"))
                    elif b.get("type") == "document" and _document_text(b):
                        out.append(("content", *_document_text(b)))
                out.append(("prompt", m, "content"))
            elif role == "user":
                out.append(("prompt", m, "content"))
        return out

    def _inbound(self, targets, session):
        """Check the request's texts; returns (blocked_result or None, statuses). Masks in place; taints the session."""
        statuses = []
        for boundary, holder, key in targets:
            text = _text_of(holder.get(key))
            if not text.strip():
                continue
            r = self.guard.result(text, boundary)
            statuses.append({"boundary": boundary, "status": r["verdict"]})
            if boundary == "content":
                self.guard.note_content(r, text, session)
            if r["verdict"] == "block" or (boundary == "content" and r["action"] in ("quarantine", "refuse")):
                return r, statuses
            if r.get("redactions"):
                _set_text(holder, key, r["redacted"])
        return None, statuses

    def _tool_result(self, text):
        """The content check of one tool definition, cached by its hash (clients resend definitions every turn)."""
        key = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
        with self._tool_lock:
            if key in self._tool_cache:
                self._tool_cache.move_to_end(key)
                return self._tool_cache[key]
        r = self.guard.result(text, "content", use_model=self.check_tools == "full")
        with self._tool_lock:
            self._tool_cache[key] = r
            while len(self._tool_cache) > MAX_CACHED_TOOLS:
                self._tool_cache.popitem(last=False)
        return r

    def _tools(self, defs, session, statuses):
        """Check the request's tool definitions; returns the first blocking result, or None. Flagged ones taint the
        session. One status sums them up; each flagged definition gets its own."""
        if self.check_tools == "off" or not defs:
            return None
        worst = "allow"
        for name, text in defs:
            r = self._tool_result(text)
            if r["verdict"] == "allow":
                continue
            worst = max(worst, r["verdict"], key=("allow", "redact", "review", "block").index)
            statuses.append({"boundary": "content", "status": r["verdict"], "part": "tool definition", "tool": name})
            self.guard.note_content(r, text, session)
            if r["verdict"] == "block" or r["action"] in ("quarantine", "refuse"):
                return r
        statuses.append({"boundary": "content", "status": worst, "part": "tool definitions", "count": len(defs)})
        return None

    def _output(self, text, query, statuses, what="output"):
        r = self.guard.result(text, "output", {"query": query} if query else None)
        statuses.append({"boundary": "output", "status": r["verdict"], **({"part": what} if what != "output" else {})})
        return r

    def _server_result(self, kind, value, query, session, statuses, keys=RESULT_KEYS, text=None):
        """A result of a tool the API ran itself (web fetch, code execution, MCP connector, ...). It entered the
        model's context like a tool result and reaches the client like output, and it can't be edited (documents,
        signed or encrypted parts). So: check it as content (flagged results taint the session) and as output, and
        return a refusal message when either would block, or it carries a named credential; else None."""
        if text is None:
            text = "\n".join(t for t in _strings(value, keys=keys) if t.strip())
        if not text.strip():
            return None
        r = self.guard.result(text, "content")
        statuses.append({"boundary": "content", "status": r["verdict"], "part": kind[:60]})
        self.guard.note_content(r, text, session)
        if r["verdict"] == "block" or r["action"] in ("quarantine", "refuse"):
            return r.get("blocked_message") or "Blocked by guardrail."
        o = self._output(text, query, statuses, kind[:60])
        if o["verdict"] == "block" or o.get("credentials"):
            return o.get("blocked_message") or "Blocked by guardrail."
        return None

    def _tool_refusal(self, name, args, session, statuses, task=None):
        """Check one tool call in a reply: the refusal message if it may not run, else None. task: the person's
        messages, for the optional alignment check."""
        d = self.guard.tool_call(name, args if args is not None else {}, session, task=task)
        statuses.append({"boundary": "tool_call", "status": d["decision"], "tool": str(name)[:100],
                         **({"reason": d["reason"]} if d["decision"] != "allow" else {}),
                         **({"alignment": d["alignment"]} if d.get("alignment") is not None else {})})
        if d["decision"] == "deny" or (d["decision"] == "ask" and self.on_ask == "deny"):
            return REFUSED_TOOL.format("denied" if d["decision"] == "deny" else "held for approval")
        return None

    @staticmethod
    def task(user_texts):
        """What the person asked for: their first message and, if different, their latest (tool results and
        documents excluded). The middle of a long conversation is left out; the alignment check cuts it anyway."""
        texts = [t for t in user_texts if t.strip()]
        if not texts:
            return None
        return texts[0] if len(texts) == 1 or texts[-1] == texts[0] else f"{texts[0]}\n…\n{texts[-1]}"

    def _task(self, body):
        return self.task([_text_of(m.get("content")) for m in body.get("messages") or []
                          if isinstance(m, dict) and m.get("role") == "user"])

    def _query(self, body):
        for m in reversed(body.get("messages") or []):
            if isinstance(m, dict) and m.get("role") == "user" and _text_of(m.get("content")).strip():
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
            for k in [k for k in h if k.lower() in ("authorization", "x-api-key")]:
                h.pop(k)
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

    def handle(self, body, headers, principal=None, api=None):
        """Returns (status, response dict, stream: bool, session id). `api="responses"`: the OpenAI Responses API.
        The session id is the caller's view (not scoped to the principal): what `/v1/taint/clear` takes."""
        rs = self.responses if api == "responses" else None
        if api == "responses" and rs is None:
            raise ProxyError(404, "the Responses API needs an openai-flavor proxy")
        if rs is None and not isinstance(body.get("messages"), list):
            raise ProxyError(400, "messages must be an array")
        stream = bool(body.get("stream"))
        try:
            sid = self.session(body, headers, api)
            targets = rs.targets(body) if rs else self._targets(body)
            defs = tool_definitions(body.get("tools")) if self.check_tools != "off" else []
        except ValueError as e:
            raise ProxyError(400, str(e)) from e
        session = f"{principal}:{sid}" if principal else sid
        statuses = []
        blocked = self._tools(defs, session, statuses)
        if not blocked:
            blocked, more = self._inbound(targets, session)
            statuses += more
        if blocked:
            msg = blocked.get("blocked_message") or "Blocked by guardrail."
            return 200, (rs.refusal if rs else self._refusal)(body, msg, statuses), stream, sid
        up = {k: v for k, v in body.items() if k not in ("stream", "stream_options")}
        code, resp = self._call(up, headers, self.responses_url if rs else None)
        if code != 200:
            return code, resp, False, sid
        if not isinstance(resp, dict):
            raise _malformed("not an object")
        if rs:
            rs.reply(resp, rs.query(body), session, statuses, _malformed, rs.task(body))
            rs.remember(resp, sid)
        elif self.flavor == "openai":
            self._openai_reply(resp, self._query(body), session, statuses, self._task(body))
        else:
            self._anthropic_reply(resp, self._query(body), session, statuses, self._task(body))
        resp["warden"] = statuses
        return 200, resp, stream, sid

    def _openai_reply(self, resp, query, session, statuses, task=None):
        choices = resp.get("choices")
        if not isinstance(choices, list) or not all(isinstance(c, dict) for c in choices):
            raise _malformed("choices")
        for ch in choices:
            m = ch.get("message")
            if not isinstance(m, dict):
                raise _malformed("message")
            calls = m.get("tool_calls") or []
            if not isinstance(calls, list) or not all(
                    isinstance(tc, dict) and isinstance(tc.get("custom" if tc.get("type") == "custom" else "function"), dict)
                    for tc in calls):
                raise _malformed("tool_calls")
            if m.get("function_call") is not None and not isinstance(m["function_call"], dict):
                raise _malformed("function_call")
            for key in ("reasoning_content", "reasoning"):          # reasoning text some servers return
                if isinstance(m.get(key), str) and m[key].strip():
                    r = self._output(m[key], query, statuses, "reasoning")
                    if r["verdict"] == "block":
                        m.pop(key)
                    elif r.get("redactions"):
                        m[key] = r["redacted"]
            c = m.get("content")
            if c is not None and not isinstance(c, str) and not (isinstance(c, list) and all(
                    isinstance(p, dict) and (p.get("type") not in TEXT_TYPES or isinstance(p.get("text"), str))
                    for p in c)):
                raise _malformed("message content")
            text = _text_of(m.get("content"))                         # a string, or text parts
            if text.strip():
                r = self._output(text, query, statuses)
                if r["verdict"] == "block":
                    self._refuse_choice(ch, r.get("blocked_message") or "Blocked by guardrail.")
                    continue
                if r.get("redactions"):
                    _set_text(m, "content", r["redacted"])
            # function tools, custom (free-form) tools, and the legacy single function_call
            fns = [(tc["custom"].get("name"), tc["custom"].get("input")) if tc.get("type") == "custom"
                   else (tc["function"].get("name"), _json_or_text(tc["function"].get("arguments"))) for tc in calls]
            if m.get("function_call"):
                fns.append((m["function_call"].get("name"), _json_or_text(m["function_call"].get("arguments"))))
            for name, args in fns:
                refusal = self._tool_refusal(name or "", args, session, statuses, task)
                if refusal:
                    self._refuse_choice(ch, refusal)
                    break

    @staticmethod
    def _refuse_choice(ch, message):
        m = ch["message"]
        for key in ("tool_calls", "function_call"):
            m.pop(key, None)
        m["content"] = message
        ch["finish_reason"] = "content_filter"

    def _anthropic_reply(self, resp, query, session, statuses, task=None):
        content = resp.get("content")
        if not isinstance(content, list) or not all(isinstance(b, dict) for b in content):
            raise _malformed("content")
        if any(b.get("type") == "text" and not isinstance(b.get("text"), str) for b in content):
            raise _malformed("text block")
        calls = [b for b in content if b.get("type") in TOOL_USE]
        refusal, kept = None, []
        for b in content:
            kind = b.get("type")
            if kind == "thinking" and isinstance(b.get("thinking"), str) and b["thinking"].strip():
                r = self._output(b["thinking"], query, statuses, "thinking")
                if r["verdict"] == "block" or r.get("redactions"):
                    if calls:                                    # signed: the API needs it back unchanged
                        refusal = r.get("blocked_message") or "Blocked by guardrail."
                    continue                                     # removed with its signature
            elif isinstance(kind, str) and kind.endswith("_tool_result"):   # run by the API itself
                refusal = self._server_result(kind, b.get("content"), query, session, statuses) or refusal
            kept.append(b)
        blocks = [b for b in kept if b.get("type") == "text" and isinstance(b.get("text"), str)]
        text = "\n".join(b["text"] for b in blocks)
        if refusal is None and text.strip():
            r = self._output(text, query, statuses)
            if r["verdict"] == "block":
                refusal = r.get("blocked_message") or "Blocked by guardrail."
            elif r.get("redactions") and blocks:
                blocks[0]["text"] = r["redacted"]
                for b in blocks[1:]:
                    b["text"] = ""
                for b in blocks:                              # cited_text can quote the masked value
                    b.pop("citations", None)
        if refusal is None:
            for b in calls:
                if b.get("type") == "tool_use":                   # server and MCP tools already ran upstream
                    refusal = self._tool_refusal(b.get("name") or "", b.get("input"), session, statuses, task)
                    if refusal:
                        break
        if refusal is not None:
            resp["content"] = [{"type": "text", "text": refusal}]
            resp["stop_reason"] = "refusal"
        else:
            resp["content"] = kept

    # ---- server-sent events (buffered) ------------------------------------------------------------------------
    def sse(self, resp, include_usage=False, api=None):
        """The checked reply as a sequence of SSE byte strings. Blocks the stream format can't build piecewise
        (server tool results, redacted thinking, ...) are sent whole in content_block_start."""
        if api == "responses":
            yield from self.responses.sse(resp)
            return
        def ev(obj, name=None):
            return ((f"event: {name}\n" if name else "") + f"data: {json.dumps(obj)}\n\n").encode()

        if self.flavor == "openai":
            base = {"id": resp.get("id"), "object": "chat.completion.chunk", "created": resp.get("created"),
                    "model": resp.get("model")}
            for ch in resp.get("choices") or []:
                m = ch.get("message") or {}
                delta = {"role": "assistant", "content": _text_of(m.get("content"))}
                for key in ("reasoning_content", "reasoning", "refusal", "function_call"):
                    if m.get(key) is not None:
                        delta[key] = m[key]
                if m.get("tool_calls"):
                    delta["tool_calls"] = [{**tc, "index": i} for i, tc in enumerate(m["tool_calls"])]
                yield ev({**base, "choices": [{"index": ch.get("index", 0), "delta": delta, "finish_reason": None}]})
                yield ev({**base, "choices": [{"index": ch.get("index", 0), "delta": {},
                                               "finish_reason": ch.get("finish_reason")}],
                          "warden": resp.get("warden")})
            if include_usage and resp.get("usage"):
                yield ev({**base, "choices": [], "usage": resp["usage"]})
            yield b"data: [DONE]\n\n"
            return
        start = {k: v for k, v in resp.items() if k not in ("content", "stop_reason", "stop_sequence", "warden")}
        yield ev({"type": "message_start", "message": {**start, "content": [], "stop_reason": None,
                                                        "stop_sequence": None}}, "message_start")
        for i, b in enumerate(resp.get("content") or []):
            kind = b.get("type")
            if kind == "text":
                yield ev({"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}},
                         "content_block_start")
                yield ev({"type": "content_block_delta", "index": i, "delta": {"type": "text_delta", "text": b["text"]}},
                         "content_block_delta")
                for c in b.get("citations") or []:
                    yield ev({"type": "content_block_delta", "index": i,
                              "delta": {"type": "citations_delta", "citation": c}}, "content_block_delta")
            elif kind == "thinking":
                yield ev({"type": "content_block_start", "index": i,
                          "content_block": {"type": "thinking", "thinking": ""}}, "content_block_start")
                yield ev({"type": "content_block_delta", "index": i,
                          "delta": {"type": "thinking_delta", "thinking": b.get("thinking", "")}}, "content_block_delta")
                if b.get("signature"):
                    yield ev({"type": "content_block_delta", "index": i,
                              "delta": {"type": "signature_delta", "signature": b["signature"]}}, "content_block_delta")
            elif kind in TOOL_USE:
                yield ev({"type": "content_block_start", "index": i, "content_block": {**b, "input": {}}},
                         "content_block_start")
                yield ev({"type": "content_block_delta", "index": i,
                          "delta": {"type": "input_json_delta", "partial_json": json.dumps(b.get("input", {}))}},
                         "content_block_delta")
            else:                                        # redacted_thinking, server tool results, ...
                yield ev({"type": "content_block_start", "index": i, "content_block": b}, "content_block_start")
            yield ev({"type": "content_block_stop", "index": i}, "content_block_stop")
        yield ev({"type": "message_delta", "delta": {"stop_reason": resp.get("stop_reason"),
                                                     "stop_sequence": resp.get("stop_sequence")},
                  "usage": {"output_tokens": (resp.get("usage") or {}).get("output_tokens", 0)},
                  "warden": resp.get("warden")}, "message_delta")
        yield ev({"type": "message_stop"}, "message_stop")
