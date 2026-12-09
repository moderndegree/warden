"""The OpenAI Responses API (/v1/responses) for the guarding proxy (server/proxy.py, flavor openai).

Request (`input` is a string or a list of items):
- the person's messages since the model's last output are checked at `prompt`;
- tool outputs since then (`function_call_output`, `custom_tool_call_output`, `local_shell_call_output`,
  `mcp_call_output`, ...: any item type ending in `_output`) are `content` and taint the session;
- `instructions` and system/developer messages only with `check_system`, as `content`.

Reply (`output` items):
- `message` text is checked at `output` (masked in place, or the reply is refused);
- `reasoning` items (summary and reasoning text) too; the API needs a reasoning item back with the function call it
  precedes, so one that would be masked or blocked is removed, and the reply is refused if it also calls a tool;
- items the client acts on (`function_call`, `custom_tool_call`, `shell_call`, `local_shell_call`, `apply_patch_call`,
  `computer_call`, `mcp_approval_request`, and any other `*_call` the API doesn't run itself) each go through the
  tool-call check;
- `mcp_list_tools` items (the tool definitions the API fetched from an MCP server) are checked like server results;
- results of tools the API runs itself (`mcp_call` output, code interpreter logs, file search results) are checked as
  content and as output, unedited: the reply is refused when they'd be blocked or carry a named credential.

Session: `X-Warden-Session`, else the session of `previous_response_id` (remembered in memory for the last
10,000 replies; an unknown one gets its own session, never a shared one), else a hash of the first user message.
A reply warden can't read where it checks is refused (502), as in the other APIs.
"""
import json
import time
import uuid
from collections import OrderedDict

from .proxy import _json_or_text, _text_of, conversation_id, tool_definitions

# Items the client acts on: (key holding the tool name, or the name itself, key holding the arguments). Any other
# *_call item that isn't one the API runs itself is checked too, named by its type, with the whole item as arguments.
CLIENT_CALLS = {"function_call": ("name", "arguments"), "custom_tool_call": ("name", "input"),
                "local_shell_call": ("=local_shell", "action"), "shell_call": ("=shell", "action"),
                "apply_patch_call": ("=apply_patch", "operation"), "computer_call": ("=computer", "action"),
                "mcp_approval_request": ("name", "arguments")}
SERVER_RESULTS = {"mcp_call": ("output", "error"), "code_interpreter_call": ("outputs",),
                  "file_search_call": ("results",)}
SERVER_CALLS = ("web_search_call", "file_search_call", "code_interpreter_call", "mcp_call", "image_generation_call",
                "mcp_list_tools")
MAX_REMEMBERED = 10_000


REASONING_TYPES = ("summary_text", "reasoning_text")
RESULT_KEYS = ("text", "logs", "output", "content")


def _items(body):
    inp = body.get("input")
    if isinstance(inp, str):
        return [{"type": "message", "role": "user", "content": inp}]
    if inp is None:
        return []
    if not isinstance(inp, list):
        raise ValueError("input must be a string or an array")
    return [i for i in inp if isinstance(i, dict)]


def _kind(item):
    kind = item.get("type") or ("message" if "role" in item else None)
    return kind if isinstance(kind, str) else None


def _client_call(item):
    """(name, arguments) of an item the client acts on, else None."""
    kind = _kind(item)
    if kind in CLIENT_CALLS:
        name_key, args_key = CLIENT_CALLS[kind]
        name = name_key[1:] if name_key.startswith("=") else item.get(name_key)
        return str(name or ""), _json_or_text(item.get(args_key))
    if isinstance(kind, str) and kind.endswith("_call") and kind not in SERVER_CALLS:
        return kind, {k: v for k, v in item.items() if k not in ("type", "id", "status")}
    return None


def _model_item(item):
    kind = _kind(item)
    return kind == "reasoning" or kind in SERVER_CALLS or _client_call(item) is not None or (
        kind == "message" and item.get("role") == "assistant")


class Responses:
    def __init__(self, proxy):
        self.p = proxy
        self.sessions = OrderedDict()                 # response id → session, for previous_response_id

    # ---- session ----------------------------------------------------------------------------------------------
    def session(self, body, header_sid):
        """X-Warden-Session, else the session of previous_response_id, else a hash of the first user message."""
        prev = body.get("previous_response_id")
        if header_sid:
            return header_sid
        if isinstance(prev, str) and prev:
            # a chain warden doesn't remember (restart, another replica): its own session, never a shared one
            return self.sessions.get(prev) or conversation_id("responses-after", prev)
        first = next((_text_of(i.get("content")) for i in _items(body)
                      if _kind(i) == "message" and i.get("role") == "user"), None)
        if first is None:                             # no user message to key on: the whole opening
            first = json.dumps(body.get("input"), sort_keys=True, default=str)[:4000]
        return conversation_id("responses", first)

    def remember(self, resp, session):
        rid = resp.get("id")
        if isinstance(rid, str):
            self.sessions[rid] = session
            while len(self.sessions) > MAX_REMEMBERED:
                self.sessions.popitem(last=False)

    # ---- request ----------------------------------------------------------------------------------------------
    def targets(self, body):
        """(boundary, holder, key) for every text the request carries that warden checks."""
        items = _items(body)
        out = []
        if self.p.check_system:
            if isinstance(body.get("instructions"), str):
                out.append(("content", body, "instructions"))
            out += [("content", i, "content") for i in items
                    if _kind(i) == "message" and i.get("role") in ("system", "developer")]
        last_model = max((n for n, i in enumerate(items) if _model_item(i)), default=-1)
        for i in items[last_model + 1:]:
            kind = _kind(i)
            if isinstance(kind, str) and kind.endswith("_output"):
                out.append(("content", i, "output"))
            elif kind == "message" and i.get("role") == "user":
                out.append(("prompt", i, "content"))
        if isinstance(body.get("input"), str):            # the string form: check (and mask) it in place
            out = [t for t in out if t[0] != "prompt"] + [("prompt", body, "input")]
        return out

    def query(self, body):
        for i in reversed(_items(body)):
            if _kind(i) == "message" and i.get("role") == "user" and _text_of(i.get("content")).strip():
                return _text_of(i["content"])
        return None

    # ---- reply ------------------------------------------------------------------------------------------------
    def task(self, body):
        return self.p.task([_text_of(i.get("content")) for i in _items(body)
                            if _kind(i) == "message" and i.get("role") == "user"])

    def reply(self, resp, query, session, statuses, malformed, task=None):
        out = resp.get("output")
        if not isinstance(out, list) or not all(isinstance(i, dict) for i in out):
            raise malformed("output")
        calls = [c for c in map(_client_call, out) if c]
        refusal, kept = None, []
        for item in out:
            kind = _kind(item)
            if kind == "message":
                parts = item.get("content")
                if not isinstance(parts, list) or not all(
                        isinstance(c, dict) and (c.get("type") != "output_text" or isinstance(c.get("text"), str))
                        for c in parts):
                    raise malformed("message content")
                text = _text_of(parts, ("output_text",))
                if text.strip():
                    r = self.p._output(text, query, statuses)
                    if r["verdict"] == "block":
                        refusal = r.get("blocked_message") or "Blocked by guardrail."
                    elif r.get("redactions"):
                        texts = [c for c in parts if c.get("type") == "output_text"]
                        texts[0]["text"] = r["redacted"]
                        for c in texts:
                            c["annotations"] = []
                        for c in texts[1:]:
                            c["text"] = ""
            elif kind == "reasoning":
                text = "\n".join(_text_of(item.get(k), REASONING_TYPES) for k in ("summary", "content")).strip()
                if text:
                    r = self.p._output(text, query, statuses, "reasoning")
                    if r["verdict"] == "block" or r.get("redactions"):
                        if calls:                         # the API needs it back with the call that follows
                            refusal = r.get("blocked_message") or "Blocked by guardrail."
                        continue
            elif kind == "mcp_list_tools":
                tools = item.get("tools") if isinstance(item.get("tools"), list) else []
                text = "\n\n".join(t for _, t in tool_definitions(tools) if t.strip())
                refusal = self.p._server_result(kind, None, query, session, statuses, text=text) or refusal
            elif kind in SERVER_RESULTS:
                value = [item.get(k) for k in SERVER_RESULTS[kind]]
                refusal = self.p._server_result(kind, value, query, session, statuses, RESULT_KEYS) or refusal
            kept.append(item)
        if refusal is None:
            for name, args in calls:
                refusal = self.p._tool_refusal(name, args, session, statuses, task)
                if refusal:
                    break
        resp.pop("output_text", None)                # a convenience copy of the text, maybe unmasked: clients rebuild it
        resp["output"] = [_message(refusal)] if refusal is not None else kept

    def refusal(self, body, message, statuses):
        return {"id": f"resp_warden_{uuid.uuid4().hex[:12]}", "object": "response", "created_at": int(time.time()),
                "status": "completed", "model": body.get("model", ""), "output": [_message(message)],
                "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}, "warden": statuses}

    # ---- server-sent events (buffered) ------------------------------------------------------------------------
    def sse(self, resp):
        seq = iter(range(1 << 30))

        def ev(kind, **fields):
            obj = {"type": kind, "sequence_number": next(seq), **fields}
            return f"event: {kind}\ndata: {json.dumps(obj)}\n\n".encode()

        start = {**resp, "status": "in_progress", "output": []}
        start.pop("warden", None)
        yield ev("response.created", response=start)
        yield ev("response.in_progress", response=start)
        for n, item in enumerate(resp.get("output") or []):
            kind, iid = item.get("type"), item.get("id")
            if kind == "message":
                yield ev("response.output_item.added", output_index=n, item={**item, "status": "in_progress",
                                                                             "content": []})
                for c, part in enumerate(item.get("content") or []):
                    if part.get("type") != "output_text":
                        yield ev("response.content_part.added", item_id=iid, output_index=n, content_index=c, part=part)
                        yield ev("response.content_part.done", item_id=iid, output_index=n, content_index=c, part=part)
                        continue
                    empty = {**part, "text": "", "annotations": []}
                    yield ev("response.content_part.added", item_id=iid, output_index=n, content_index=c, part=empty)
                    yield ev("response.output_text.delta", item_id=iid, output_index=n, content_index=c,
                             delta=part.get("text", ""), logprobs=[])
                    yield ev("response.output_text.done", item_id=iid, output_index=n, content_index=c,
                             text=part.get("text", ""), logprobs=[])
                    yield ev("response.content_part.done", item_id=iid, output_index=n, content_index=c, part=part)
            elif kind == "function_call":
                yield ev("response.output_item.added", output_index=n, item={**item, "status": "in_progress",
                                                                             "arguments": ""})
                yield ev("response.function_call_arguments.delta", item_id=iid, output_index=n,
                         delta=item.get("arguments", ""))
                yield ev("response.function_call_arguments.done", item_id=iid, output_index=n,
                         arguments=item.get("arguments", ""))
            else:
                yield ev("response.output_item.added", output_index=n, item=item)
            yield ev("response.output_item.done", output_index=n, item=item)
        yield ev("response.completed", response=resp)


def _message(text):
    return {"type": "message", "id": f"msg_warden_{uuid.uuid4().hex[:12]}", "status": "completed",
            "role": "assistant", "content": [{"type": "output_text", "text": text, "annotations": []}]}
