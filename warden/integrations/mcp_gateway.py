"""`warden mcp-proxy`: a guarding gateway in front of any stdio MCP server. Neither the client nor the server changes;
only the client's config does:

    {"mcpServers": {"files": {"command": "warden",
                              "args": ["mcp-proxy", "--name", "files", "--", "npx", "-y", "some-mcp-server", "/data"]}}}

It relays newline-delimited JSON-RPC between the client (its stdin/stdout) and the server (a child process), and
checks what crosses:

- **client → server `tools/call`**: the tool-call check (core/toolcall.py) with the gateway's session taint, under
  the name `mcp__<name>__<tool>` so the policy's MCP patterns apply. `deny` (and `ask`, unless `--ask allow`:
  nobody is there to ask) answers the client with an `isError` result; the server never sees the call.
- **server → client `tools/list`**: each definition (name, title, description, schemas, annotations) is checked as
  `content` (core/tooldefs.py): a blocked one is dropped from the list, a flagged one taints the session. With
  `--pins FILE`, definitions are trusted on first use and a tool whose definition later changes is withheld until
  its entry is removed from the file (a "rug pull": approved once, changed later).
- **server → client results** of `tools/call`, `resources/read` and `prompts/get`: checked as `content`. Flagged
  taints the session; blocked is replaced by an `isError` result (or an error, for resources and prompts); secrets
  the policy masks are masked in the text parts.
- **server → client `sampling/createMessage`** requests (the server asking the client's model): their messages are
  checked as content; a blocked request is answered with an error and never reaches the client.

Everything else passes through unchanged. A client batch (a JSON array; MCP dropped batching) is refused; a server
batch is checked item by item. A line from the server that isn't JSON is dropped (stdout must carry only protocol
messages). If a check fails, the gateway fails closed (the call is refused, the result withheld) unless
WARDEN_FAIL_OPEN=1. Diagnostics go to stderr.

Session: `--session ID`, else one per gateway process. Taint is shared with other integrations that use the same
session id. Only stdio servers are supported; for HTTP servers, put a stdio bridge in front.
"""
import json
import os
import subprocess
import sys
import threading
import uuid
from pathlib import Path

from ..core.tooldefs import TOOL_CHECKS, ToolDefinitions, tool_definitions
from ..files import write_private

REFUSED = "Blocked by guardrail: {}."
TOOL_RESULT_PARTS = ("text",)
MAX_ID = 200


def _key(msg_id):
    return json.dumps(msg_id, sort_keys=True)[:MAX_ID]


def _say(*parts):
    print("warden mcp-proxy:", *parts, file=sys.stderr, flush=True)


def _texts(content):
    """(holder, key) for each text in MCP content items: text items and embedded text resources."""
    out = []
    for item in content if isinstance(content, list) else []:
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("text"), str):
            out.append((item, "text"))
        res = item.get("resource")
        if isinstance(res, dict) and isinstance(res.get("text"), str):
            out.append((res, "text"))
    return out


class Gateway:
    def __init__(self, guard, name, session=None, on_ask="deny", check_tools="rules", pins=None):
        if on_ask not in ("deny", "allow"):
            raise ValueError("--ask must be deny or allow")
        if check_tools not in TOOL_CHECKS:
            raise ValueError("--check-tools must be rules, full or off")
        self.guard, self.name, self.on_ask = guard, name, on_ask
        self.session = session or f"mcp-gw-{uuid.uuid4().hex[:16]}"
        self.tooldefs = ToolDefinitions(guard, check_tools)
        self.pins_path = Path(pins) if pins else None
        self.pins = self._load_pins()
        self.pending = {}                       # client request id → (method, tool name)
        self.descriptions = {}                  # tool name → its description (tools/list), for the alignment check
        self.lock = threading.Lock()
        self.fail_open = os.environ.get("WARDEN_FAIL_OPEN") == "1"

    # ---- pins -------------------------------------------------------------------------------------------------
    def _load_pins(self):
        if not self.pins_path or not self.pins_path.exists():
            return {}
        data = json.loads(self.pins_path.read_text())
        if not isinstance(data, dict):
            raise ValueError(f"{self.pins_path}: not a JSON object")
        return data

    def _pin_ok(self, tool, text):
        """True when the definition matches its pin (pinning it on first sight); False when it changed."""
        if not self.pins_path:
            return True
        import hashlib
        h = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
        with self.lock:
            server = self.pins.setdefault(self.name, {})
            if server.get(tool) in (None, h):
                if server.get(tool) is None:
                    server[tool] = h
                    write_private(self.pins_path, json.dumps(self.pins, indent=1, sort_keys=True))
                return True
        return False

    # ---- client → server --------------------------------------------------------------------------------------
    def from_client(self, msg):
        """(message to forward to the server or None, reply to send the client or None)."""
        if isinstance(msg, list):
            return None, {"jsonrpc": "2.0", "id": None,
                          "error": {"code": -32600, "message": "batches aren't supported by warden mcp-proxy"}}
        if not isinstance(msg, dict) or "method" not in msg or "id" not in msg:
            return msg, None                     # a notification, or a response to a server request
        method, params = msg.get("method"), msg.get("params") if isinstance(msg.get("params"), dict) else {}
        tool = params.get("name") if method == "tools/call" else None
        with self.lock:
            self.pending[_key(msg["id"])] = (method, tool)
        if method != "tools/call":
            return msg, None
        try:
            args = params.get("arguments")
            desc = self.descriptions.get(str(tool))
            d = self.guard.tool_call(f"mcp__{self.name}__{tool}", args if isinstance(args, dict) else {},
                                     self.session, **({"description": desc} if desc else {}))
            decision, reason = d["decision"], d["reason"]
        except Exception as e:                   # noqa: BLE001 - fail closed unless told otherwise
            if self.fail_open:
                _say(f"check failed ({type(e).__name__}); forwarding unchecked (WARDEN_FAIL_OPEN=1)")
                return msg, None
            decision, reason = "deny", f"warden couldn't check it ({type(e).__name__})"
        if decision == "deny" or (decision == "ask" and self.on_ask == "deny"):
            with self.lock:
                self.pending.pop(_key(msg["id"]), None)
            what = "denied" if decision == "deny" else "held for approval"
            _say(f"{tool}: {what} ({reason})")
            return None, {"jsonrpc": "2.0", "id": msg["id"], "result": {
                "content": [{"type": "text", "text": REFUSED.format(f"this call was {what}: {reason}")}],
                "isError": True}}
        return msg, None

    # ---- server → client --------------------------------------------------------------------------------------
    def from_server(self, msg):
        """(message to send the client or None, reply to send the server or None)."""
        if isinstance(msg, list):
            out = [m for m in (self.from_server(x)[0] for x in msg) if m is not None]
            return (out or None), None
        if not isinstance(msg, dict):
            return None, None
        if msg.get("method") == "sampling/createMessage" and "id" in msg:
            return self._sampling(msg)
        if "method" in msg or "id" not in msg:
            return msg, None                     # a notification or another server request
        with self.lock:
            method, _tool = self.pending.pop(_key(msg["id"]), (None, None))
        result = msg.get("result")
        tracked = method in ("tools/list", "tools/call", "resources/read", "prompts/get")
        if not tracked:
            return msg, None                     # a request warden doesn't check
        if not isinstance(result, dict) and not isinstance(msg.get("error"), dict):
            _say(f"{method}: a reply of an unexpected shape; not passed on unchecked")
            return {"jsonrpc": "2.0", "id": msg["id"], "error": {
                "code": -32603, "message": REFUSED.format("the server's reply had an unexpected shape")}}, None
        try:
            if isinstance(msg.get("error"), dict):
                msg.pop("result", None)          # both is invalid JSON-RPC: never pass a result unchecked
                self._error(msg)                 # error text reaches the model too
            elif method == "tools/list":
                self._tools_list(result)
            elif method == "tools/call":
                self._result(msg, result, result.get("content"), tool_result=True)
            elif method == "resources/read":
                self._result(msg, result, result.get("contents"))
            elif method == "prompts/get":
                msgs = result.get("messages") if isinstance(result.get("messages"), list) else []
                self._result(msg, result, [m.get("content") for m in msgs if isinstance(m, dict)])
        except Exception as e:                   # noqa: BLE001
            if not self.fail_open:
                _say(f"{method}: check failed ({type(e).__name__}); withheld")
                return {"jsonrpc": "2.0", "id": msg["id"], "error": {
                    "code": -32603, "message": REFUSED.format(f"warden couldn't check it ({type(e).__name__})")}}, None
            _say(f"{method}: check failed ({type(e).__name__}); passed unchecked (WARDEN_FAIL_OPEN=1)")
        return msg, None

    def _tools_list(self, result):
        tools = result.get("tools")
        if not isinstance(tools, list):
            return
        kept = []
        for t in tools:
            if not isinstance(t, dict):
                continue
            (name, text), = tool_definitions([t])
            if not self._pin_ok(name, json.dumps(t, sort_keys=True)):
                _say(f"tool {name!r} changed since it was pinned in {self.pins_path}; withheld. Review it, then "
                     f"remove its entry to accept the change.")
                continue
            r = self.tooldefs.result(text)
            if r["verdict"] != "allow":
                self.guard.note_content(r, text, self.session)
            if r["verdict"] == "block" or r["action"] in ("quarantine", "refuse"):
                _say(f"tool {name!r} dropped: its definition was blocked ({', '.join(r['categories'])})")
                continue
            kept.append(t)
            if isinstance(t.get("description"), str):
                self.descriptions[str(t.get("name"))] = t["description"]
        result["tools"] = kept

    def _result(self, msg, result, content, tool_result=False):
        """Check a result's text parts as one content text; withhold it when blocked, mask secrets in place."""
        parts = []
        for c in content if isinstance(content, list) else []:
            parts += _texts(c if isinstance(c, list) else [c])
        texts = [h[k] for h, k in parts]
        structured = result.get("structuredContent")
        if structured is not None:
            texts.append(json.dumps(structured, ensure_ascii=False))
        text = "\n\n".join(t for t in texts if t.strip())
        if not text.strip():
            return
        r = self.guard.result(text, "content")
        self.guard.note_content(r, text, self.session)
        cut = self.guard.cut_flagged(r, r["redacted"] if r.get("redactions") else text, self.session) \
            if r["action"] == "pass_excised" and tool_result else None
        if cut is not None:                               # the flagged passages cut; the rest as one text part
            if cut != text:
                _say(f"flagged passages removed ({', '.join(r['categories'])})")
                result["content"] = [{"type": "text", "text": cut}]
                result.pop("structuredContent", None)
            return
        if r["verdict"] == "block" or r["action"] in ("quarantine", "refuse"):
            why = r.get("blocked_message") or REFUSED.format("the result was withheld")
            _say(f"result withheld ({', '.join(r['categories'])})")
            if tool_result:
                msg["result"] = {"content": [{"type": "text", "text": why}], "isError": True}
            else:
                msg.pop("result", None)
                msg["error"] = {"code": -32603, "message": why}
            return
        if r.get("redactions"):
            for holder, key in parts:
                holder[key] = self.guard.result(holder[key], "content", use_model=False).get("redacted") or holder[key]
            if structured is not None:
                masked = self.guard.result(json.dumps(structured, ensure_ascii=False), "content", use_model=False)
                try:
                    result["structuredContent"] = json.loads(masked.get("redacted") or "null")
                except ValueError:
                    result.pop("structuredContent", None)

    def _error(self, msg):
        err = msg["error"]
        text = "\n".join(str(err.get(k)) for k in ("message", "data") if err.get(k) is not None)
        if not text.strip():
            return
        r = self.guard.result(text, "content")
        self.guard.note_content(r, text, self.session)
        if r["verdict"] == "block" or r["action"] in ("quarantine", "refuse") or r.get("redactions"):
            _say(f"error message withheld ({', '.join(r['categories'])})")
            msg["error"] = {"code": err.get("code", -32603), "message": REFUSED.format("the error message was withheld")}

    def _sampling(self, msg):
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        texts = [t for m in params.get("messages") or [] if isinstance(m, dict)
                 for h, k in _texts(m.get("content") if isinstance(m.get("content"), list) else [m.get("content")])
                 for t in [h[k]]]
        if isinstance(params.get("systemPrompt"), str):
            texts.append(params["systemPrompt"])
        text = "\n\n".join(texts)
        try:
            r = self.guard.result(text, "content") if text.strip() else None
        except Exception as e:                   # noqa: BLE001
            if self.fail_open:
                return msg, None
            r = {"verdict": "block", "action": "quarantine", "categories": [type(e).__name__]}
        if r and (r["verdict"] == "block" or r["action"] in ("quarantine", "refuse")):
            _say(f"sampling request refused ({', '.join(r['categories'])})")
            return None, {"jsonrpc": "2.0", "id": msg["id"], "error": {
                "code": -32600, "message": REFUSED.format("the sampling request was refused")}}
        if r:
            self.guard.note_content(r, text, self.session)
        return msg, None


class _Out:
    """A line writer shared by both pumps."""

    def __init__(self, stream):
        self.stream, self.lock = stream, threading.Lock()

    def send(self, msg):
        data = json.dumps(msg, separators=(",", ":")) + "\n"
        with self.lock:
            self.stream.write(data)
            self.stream.flush()


def _pump(src, handle, forward, reply, label):
    for line in src:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            if label == "server":
                _say("dropped a line from the server that isn't JSON")
                continue
            reply.send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
            continue
        out, back = handle(msg)
        if out is not None:
            forward.send(out)
        if back is not None:
            reply.send(back)


def run(guard, command, name=None, session=None, on_ask="deny", check_tools="rules", pins=None,
        stdin=None, stdout=None):
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    if not command:
        raise SystemExit("warden mcp-proxy: give the server command after --")
    gw = Gateway(guard, name or Path(command[0]).name, session, on_ask, check_tools, pins)
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,  # noqa: S603 - the user's server
                             text=True, encoding="utf-8", bufsize=1)
    to_server, to_client = _Out(child.stdin), _Out(stdout)

    def client():
        try:
            _pump(stdin, gw.from_client, to_server, to_client, "client")
        except OSError:                          # the server went away
            pass
        finally:
            try:
                child.stdin.close()              # the client is done: let the server exit
            except OSError:
                pass

    server = threading.Thread(target=_pump, args=(child.stdout, gw.from_server, to_client, to_server, "server"),
                              daemon=True)
    server.start()
    threading.Thread(target=client, daemon=True).start()
    code = child.wait()                          # either side closing ends the gateway
    server.join(timeout=5)                       # deliver what the server wrote before it exited
    return code
