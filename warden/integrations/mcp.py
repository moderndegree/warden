"""`warden mcp`: an MCP server on stdio with one tool, `warden_check`.

Dual-era (docs/references.md, MCP): answers `server/discover` and per-request `_meta` (2026-07-28) and the
legacy `initialize` handshake (2025-11-25 and earlier revisions it lists), so current and older clients both work.

    {"mcpServers": {"warden": {"command": "warden", "args": ["mcp"]}}}

Tool `warden_check` {text, boundary?, context?} → the verdict (status, action, categories, findings without
evidence, transformed_text). An agent can check a web page, a file or a draft reply before acting on it.
stdout carries only protocol messages; diagnostics go to stderr.
"""
import json
import sys

from .. import __version__

MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
INFO = {"name": "warden", "version": __version__}
INSTRUCTIONS = ("warden_check inspects untrusted text (web pages, files, tool output, prompts, draft replies) "
                "with the local guardrails policy. Call it before acting on content you didn't write.")
TOOL = {
    "name": "warden_check",
    "title": "Check text with warden",
    "description": ("Inspect text with the local guardrails policy. boundary: prompt (what a person sent), content "
                    "(untrusted text an agent reads), outbound (text leaving for a remote service), output (a model "
                    "reply). Returns status allow | redact | review | block, the policy action, categories, and "
                    "transformed_text when something was masked."),
    "inputSchema": {"type": "object", "required": ["text"], "properties": {
        "text": {"type": "string"},
        "boundary": {"type": "string", "enum": ["prompt", "input", "content", "outbound", "output"], "default": "content"},
        "context": {"type": "object", "description": "optional: query, sources (output boundary), tag_suffix"}}},
    "annotations": {"readOnlyHint": True, "openWorldHint": False},
}


class Server:
    def __init__(self, guard=None):
        self._guard = guard

    @property
    def guard(self):
        if self._guard is None:
            from ..api import Guard
            self._guard = Guard.from_policy()
        return self._guard

    def _modern(self, params):
        return MODERN if ((params or {}).get("_meta") or {}).get("io.modelcontextprotocol/protocolVersion") == MODERN else None

    def handle(self, msg):
        """One JSON-RPC message → a response dict, or None for notifications."""
        mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
        if mid is None:
            return None                                     # notifications (initialized, cancelled): nothing to say
        ok = lambda result: {"jsonrpc": "2.0", "id": mid, "result": result}
        err = lambda code, message, data=None: {"jsonrpc": "2.0", "id": mid,
                                                "error": {"code": code, "message": message,
                                                          **({"data": data} if data else {})}}
        modern = self._modern(params)
        ver = ((params.get("_meta") or {}).get("io.modelcontextprotocol/protocolVersion"))
        if ver and ver != MODERN and method not in ("initialize",):
            return err(-32022, "Unsupported protocol version", {"supported": [MODERN, *LEGACY], "requested": ver})
        tag = {"resultType": "complete"} if modern else {}
        if method == "initialize":
            want = params.get("protocolVersion")
            return ok({"protocolVersion": want if want in LEGACY else LEGACY[0], "capabilities": {"tools": {}},
                       "serverInfo": INFO, "instructions": INSTRUCTIONS})
        if method == "server/discover":
            return ok({"resultType": "complete", "supportedVersions": [MODERN, *LEGACY],
                       "capabilities": {"tools": {}}, "_meta": {"io.modelcontextprotocol/serverInfo": INFO},
                       "instructions": INSTRUCTIONS})
        if method == "ping":
            return ok({**tag})
        if method == "tools/list":
            return ok({**tag, "tools": [TOOL]})
        if method == "tools/call":
            if params.get("name") != TOOL["name"]:
                return err(-32602, f"unknown tool {params.get('name')!r}")
            return ok({**tag, **self.call(params.get("arguments") or {})})
        return err(-32601, f"method not found: {method}")

    def call(self, args):
        from ..core.pipeline import BOUNDARIES
        from ..core import InputError
        from ..core.policy import BOUNDARY_ALIASES
        from ..server import check_result
        text = args.get("text")
        b = args.get("boundary", "content")
        b = BOUNDARY_ALIASES.get(b, b)
        if not isinstance(text, str) or b not in BOUNDARIES:
            return {"content": [{"type": "text", "text": "text (string) and a valid boundary are required"}],
                    "isError": True}
        try:
            d = check_result(self.guard.result(text, b, args.get("context")))
        except InputError as e:                    # never other errors: they may hold text
            return {"content": [{"type": "text", "text": str(e)}], "isError": True}
        keep = {k: d[k] for k in ("status", "action", "categories", "transformed_text", "blocked_message",
                                  "degraded", "findings")}
        keep["findings"] = [{k: f.get(k) for k in ("id", "category", "severity", "title")} for f in d["findings"]]
        return {"content": [{"type": "text", "text": json.dumps(keep)}], "structuredContent": keep, "isError": False}


def main(stdin=None, stdout=None):
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    from .. import telemetry
    telemetry.set_source("mcp")
    srv = Server()
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            out = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        else:
            try:
                out = srv.handle(msg) if isinstance(msg, dict) else {
                    "jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
            except Exception as e:                       # noqa: BLE001
                print(f"warden mcp: {type(e).__name__}", file=sys.stderr, flush=True)
                out = {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32603, "message": "internal error"}}
        if out is not None:
            stdout.write(json.dumps(out, separators=(",", ":")) + "\n")
            stdout.flush()
    return 0
