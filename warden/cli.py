"""warden command line.

  warden scan     [TEXT | -f FILE | stdin] [-b prompt|content|outbound|output] [--no-model] [--brief]
  warden redact   [TEXT | -f FILE | stdin] [--json]
  warden eval     [--sets dev,feedback,gandalf,jailbreak,neuralchemy,pairs,safeguard,ipi,web] [--no-model]
  warden health   [--brief]
  warden exporter [--host 127.0.0.1] [--port 9740]
  warden serve    [--host 127.0.0.1] [--port 8750] [--unix PATH] [--keys FILE] [--proxy URL] … (see warden/server)
  warden keys     new NAME | revoke NAME [--keys FILE]
  warden hook     claude-code                (a Claude Code hook: event JSON on stdin, decision on stdout)
  warden mcp                                 (MCP stdio server: warden_check)
  warden mcp-proxy [--name N] [--pins FILE] -- CMD …   (guarding gateway in front of a stdio MCP server)
  warden policy   validate FILE | import --from bedrock FILE | test CASES [--policy FILE]
  warden testbed  [--host 127.0.0.1] [--port 8740] [--token-file PATH]

Exit codes (scan): 0 allow · 3 review · 4 block · 5 redact (masked text in `redacted`) · 1 error · 2 usage. (redact): 0 nothing removed · 3 redacted.
(health): 0 ok · 3 degraded (decision model down or events log unwritable) · 1 down.

Every guard call appends an event (no text) to events.jsonl in the state directory ($WARDEN_STATE_DIR, else
~/.local/state/warden).
"""
import argparse
import json
import sys

from . import __version__

EXIT = {"allow": 0, "review": 3, "block": 4, "redact": 5}


def _text(args):
    """Input as text. Invalid UTF-8 never aborts a scan: bad bytes become U+FFFD and are scanned like the rest."""
    if getattr(args, "file", None):
        with open(args.file, "rb") as f:
            return f.read().decode("utf-8", errors="replace")
    if getattr(args, "text", None):
        return " ".join(args.text)
    if sys.stdin.isatty():
        raise SystemExit("warden: no input (pass TEXT, -f FILE, or pipe stdin)")
    return sys.stdin.buffer.read().decode("utf-8", errors="replace")


def _out(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")


def cmd_scan(args):
    from .guard import inspect
    context = {}
    if args.query:
        context["query"] = args.query
    if args.source:
        context["sources"] = [open(f, encoding="utf-8", errors="replace").read() for f in args.source]
    if args.tag_suffix:
        context["tag_suffix"] = args.tag_suffix
    if args.dry_run:
        context["shadow"] = True
    cfg = None
    if args.policy:
        from .core.policy import Policy, PolicyError
        try:
            cfg = Policy.load(args.policy)
        except (PolicyError, ValueError) as e:
            print(f"warden: {e}", file=sys.stderr)
            return 1
    r = inspect(_text(args), args.boundary, cfg=cfg, use_model=not args.no_model, context=context or None)
    if args.brief:
        top = ", ".join(f"{f['id']}({f['severity']})" for f in r["findings"][:4]) or "no findings"
        score = f" model={r['score']:.2f}" if r["score"] is not None else ""
        extra = (f" DEGRADED: a model was unavailable ({r.get('error') or 'no answer'}); verdict per on_model_down"
                 if r["degraded"] else "")
        red = f" redacted={sum(r['redactions'].values())}" if r["redactions"] else ""
        print(f"{r['verdict']} → {r['action']}{score}{red} · {top}{extra}")
        if r.get("shadow"):
            print(f"shadow: would be {r['shadow']['verdict']} → {r['shadow']['action']}")
        if r.get("blocked_message"):
            print(f"blocked message: {r['blocked_message']}")
        if r["hidden_text"]:
            print(f"hidden text: {r['hidden_text']}")
    else:
        _out(r)
    return EXIT[r["verdict"]]


def cmd_redact(args):
    from .rules import redact, strip_invisible
    r = redact(strip_invisible(_text(args)))
    if args.json:
        _out(r)
    else:
        sys.stdout.write(r["text"])
        if r["counts"]:
            print("warden: redacted " + ", ".join(f"{n} {k}" for k, n in r["counts"].items()), file=sys.stderr)
    return 3 if r["counts"] else 0


def cmd_eval(args):
    import os
    os.environ.setdefault("WARDEN_TELEMETRY", "0")     # eval runs aren't traffic
    from .evaluate import evaluate, summary
    def progress(name, i, n):
        if sys.stderr.isatty():
            print(f"\r{name}: {i}/{n}", end="", file=sys.stderr, flush=True)
    rep = evaluate([x.strip() for x in args.sets.split(",")], use_model=not args.no_model, progress=progress)
    if sys.stderr.isatty():
        print("\r", end="", file=sys.stderr)
    print(summary(rep))
    return 0


def cmd_health(args):
    from . import health
    h = health.check()
    if args.brief:
        checks = " · ".join(f"{k} {'ok' if c['ok'] else 'FAIL (' + c['detail'] + ')'}" for k, c in h["checks"].items())
        print(f"{h['status']} · {checks}")
    else:
        _out({**h, "model_up": h["checks"]["model"]["ok"], "lev_up": h["checks"]["model"]["ok"]})
    return {"ok": 0, "degraded": 3}.get(h["status"], 1)


def cmd_exporter(args):
    from .exporter import serve
    serve(args.host, args.port)


def cmd_serve(args):
    from .server import serve
    serve(args.host, args.port, args.unix, args.policy, args.keys, args.token_file, args.tls_cert, args.tls_key,
          args.client_ca, args.rate, args.burst, args.proxy, args.proxy_flavor, args.proxy_key_env,
          proxy_on_ask=args.proxy_ask, proxy_check_system=args.proxy_check_system,
          proxy_check_tools=args.proxy_check_tools,
          proxy_max_body=int(args.proxy_max_body_mib * (1 << 20)), max_connections=args.max_connections)
    return 0


def cmd_hook(args):
    from .integrations.claude_code import main
    return main()


def cmd_mcp_proxy(args):
    from . import Guard
    from .integrations.mcp_gateway import run
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    return run(Guard.from_policy(args.policy), command, args.name, args.session, args.ask, args.check_tools, args.pins)


def cmd_mcp(args):
    from .integrations.mcp import main
    return main()


def cmd_models(args):
    from .core.policy import Policy, PolicyError
    from .api import configured_policy
    from .models_cli import run
    try:
        pol = Policy.load(args.policy) if args.policy else configured_policy()
    except (PolicyError, ValueError) as e:
        print(f"warden: {e}", file=sys.stderr)
        return 1
    return run(pol, check=args.check, as_json=args.json)


def cmd_audit(args):
    """Find a text's decisions in the events log by its keyed hash (the log never holds the text)."""
    from . import telemetry
    from .core.audit import input_hmac
    h = input_hmac(_text(args))
    n = 0
    try:
        with open(telemetry.path(), encoding="utf-8") as f:
            for line in f:
                if h in line:
                    print(line.rstrip())
                    n += 1
    except FileNotFoundError:
        pass
    print(f"warden: {n} event(s) for input {h[:16]}…", file=sys.stderr)
    return 0 if n else 1


def cmd_policy(args):
    from .policy_cli import run
    return run(args)


def cmd_keys(args):
    from .server import new_key, revoke_key
    if args.action == "new":
        key = new_key(args.name, args.keys)
        print(key)
        print(f"warden: key {args.name!r} stored (hashed) in {args.keys}; this is the only time it is shown",
              file=sys.stderr)
    else:
        revoke_key(args.name, args.keys)
        print(f"warden: key {args.name!r} revoked", file=sys.stderr)
    return 0


def cmd_taint(args):
    from .api import Guard
    from .core.toolcall import taint_store
    guard = Guard.from_policy(args.policy)
    session = f"{args.principal}:{args.session}" if args.principal else args.session
    store = taint_store(guard)
    if args.action == "show":
        state = store.get(session)
        if not state:
            print("not tainted")
            return 0
        print(json.dumps({"worst": state.get("worst"), "categories": state.get("categories"),
                          "events": state.get("events"), "since": state.get("since"), "updated": state.get("updated")}))
        return 3
    print("cleared" if store.clear(session) else "not tainted")
    return 0


def cmd_testbed(args):
    from .testbed.server import serve
    serve(args.host, args.port, args.token_file)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="warden", description="Self-hosted guardrails engine for AI agents.")
    ap.add_argument("--version", action="version", version=f"warden {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def text_args(p):
        p.add_argument("text", nargs="*", help="text (default: stdin)")
        p.add_argument("-f", "--file", help="read text from FILE")

    p = sub.add_parser("scan", help="inspect text at a boundary; exit 0 allow, 3 review, 4 block, 5 redact")
    text_args(p)
    p.add_argument("-b", "--boundary", choices=["prompt", "input", "content", "outbound", "output", "tool_call"], default="prompt",
                   help="input is another name for prompt")
    p.add_argument("--no-model", dest="no_model", action="store_true", help="rules only (no model call)")
    p.add_argument("--brief", action="store_true", help="one-line summary instead of JSON")
    p.add_argument("--query", help="output boundary: the user's request (relevance check)")
    p.add_argument("--source", action="append", metavar="FILE", help="output boundary: a reference source (grounding check); repeatable")
    p.add_argument("--tag-suffix", help="evaluate only text inside <warden-guard_SUFFIX>…</warden-guard_SUFFIX>")
    p.add_argument("--dry-run", action="store_true", help="shadow mode: report what would happen (under `shadow`), exit 0")
    p.add_argument("--policy", metavar="FILE", help="policy file (.yaml/.json); default: the configured guard.json")
    p.set_defaults(fn=cmd_scan)

    p = sub.add_parser("redact", help="replace secrets and high-risk personal data; exit 3 if anything was removed")
    text_args(p)
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_redact)

    p = sub.add_parser("eval", help="measure the guard on dev, held-out, and feedback sets")
    p.add_argument("--sets", default="dev,feedback,gandalf,jailbreak,neuralchemy,pairs,safeguard,ipi,web")
    p.add_argument("--no-model", dest="no_model", action="store_true", help="rules only, as a baseline")
    p.set_defaults(fn=cmd_eval)

    p = sub.add_parser("health", help="ok / degraded / down: config, rules, decision model, events log; exit 0 / 3 / 1")
    p.add_argument("--brief", action="store_true", help="one-line summary instead of JSON")
    p.set_defaults(fn=cmd_health)

    p = sub.add_parser("exporter", help="serve /metrics (Prometheus) and /healthz for monitoring")
    p.add_argument("--host", default="127.0.0.1", help="bind address (loopback or a private/tailnet address)")
    p.add_argument("--port", type=int, default=9740)
    p.set_defaults(fn=cmd_exporter)

    p = sub.add_parser("serve", help="serve the guard over HTTP: /v1/check, ApplyGuardrail-compatible, proxy")
    p.add_argument("--host", default="127.0.0.1", help="loopback by default; others need auth, public ones TLS too")
    p.add_argument("--port", type=int, default=8750)
    p.add_argument("--unix", metavar="PATH", help="listen on a Unix socket (mode 0600) instead of TCP")
    p.add_argument("--policy", metavar="FILE", help="policy file (.yaml/.json); default: the configured guard.json")
    p.add_argument("--keys", metavar="FILE", help="API keys file (hashed; see `warden keys`)")
    p.add_argument("--token-file", metavar="FILE", help="a single bearer token (mode 0600)")
    p.add_argument("--tls-cert", metavar="FILE")
    p.add_argument("--tls-key", metavar="FILE")
    p.add_argument("--client-ca", metavar="FILE", help="require client certificates signed by this CA (mTLS)")
    p.add_argument("--rate", type=float, default=20.0, help="requests per second per caller (0 = no limit)")
    p.add_argument("--burst", type=int, default=40)
    p.add_argument("--proxy", metavar="URL", help="upstream API base for the guarding proxy (…/v1)")
    p.add_argument("--proxy-flavor", choices=["openai", "anthropic"], default="openai")
    p.add_argument("--proxy-key-env", metavar="VAR", help="upstream API key from this env var (else the client's is forwarded)")
    p.add_argument("--proxy-ask", choices=["deny", "allow"], default="deny",
                   help="a tool call in a reply that warden would ask about: refuse it (default; nobody is there to ask) "
                        "or let it through, marked")
    p.add_argument("--proxy-check-system", action="store_true",
                   help="also check system/developer prompts as content (for apps that put retrieved text there)")
    p.add_argument("--proxy-check-tools", choices=["rules", "full", "off"], default="rules",
                   help="check the request's tool definitions as content: rules only (default), with the model too, "
                        "or not at all")
    p.add_argument("--proxy-max-body-mib", type=float, default=8, metavar="MIB", help="proxy request size limit")
    p.add_argument("--max-connections", type=int, default=64, help="connections served at once; more are closed")
    p.set_defaults(fn=cmd_serve)

    p = sub.add_parser("hook", help="agent hooks: `warden hook claude-code` reads a Claude Code hook event on stdin")
    p.add_argument("agent", choices=["claude-code"])
    p.set_defaults(fn=cmd_hook)

    p = sub.add_parser("models", help="which models a policy uses and where; --check probes them; exit 3 if one in use is down")
    p.add_argument("--policy", metavar="FILE", help="policy file (default: the configured guard.json)")
    p.add_argument("--check", action="store_true", help="probe each endpoint (GET …/models)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_models)

    p = sub.add_parser("audit", help="find a text's past decisions in the events log (by keyed hash)")
    text_args(p)
    p.set_defaults(fn=cmd_audit)

    p = sub.add_parser("mcp", help="MCP server on stdio with warden_check and warden_tool_call tools")
    p.set_defaults(fn=cmd_mcp)
    p = sub.add_parser("mcp-proxy", help="guard a stdio MCP server: warden mcp-proxy [options] -- COMMAND [ARGS…]")
    p.add_argument("--name", help="the server's name in tool-call checks (mcp__NAME__tool); default: the command's")
    p.add_argument("--session", help="taint session id (default: one per gateway process)")
    p.add_argument("--ask", choices=["deny", "allow"], default="deny",
                   help="a tool call warden would ask about: refuse it (default; nobody is there to ask) or let it run")
    p.add_argument("--check-tools", choices=["rules", "full", "off"], default="rules",
                   help="check tool definitions: rules only (default), with the model too, or not at all")
    p.add_argument("--pins", metavar="FILE", help="pin tool definitions on first use; withhold a tool whose "
                                                  "definition changes later")
    p.add_argument("--policy", metavar="FILE", help="policy file (.yaml/.json); default: the configured guard.json")
    p.add_argument("command", nargs=argparse.REMAINDER, help="-- then the server command")
    p.set_defaults(fn=cmd_mcp_proxy)

    p = sub.add_parser("policy", help="validate, test, or import policies")
    psub = p.add_subparsers(dest="policy_cmd", required=True)
    q = psub.add_parser("validate", help="check a policy file; print its name, version and hash")
    q.add_argument("file")
    q = psub.add_parser("import", help="convert a Bedrock guardrail (GetGuardrail JSON) into a warden policy")
    q.add_argument("--from", dest="source", choices=["bedrock"], required=True)
    q.add_argument("file", nargs="?", help="GetGuardrail response JSON (or use --guardrail-id with boto3)")
    q.add_argument("--guardrail-id")
    q.add_argument("--guardrail-version")
    q.add_argument("--region")
    q.add_argument("-o", "--output", help="write here (.yaml or .json); default stdout (JSON)")
    q = psub.add_parser("test", help="run a policy against expected verdicts (YAML/JSON cases); exit 1 on a mismatch")
    q.add_argument("cases")
    q.add_argument("--policy")
    p.set_defaults(fn=cmd_policy)

    p = sub.add_parser("keys", help="manage API keys for `warden serve`")
    p.add_argument("action", choices=["new", "revoke"])
    p.add_argument("name")
    p.add_argument("--keys", default="~/.config/warden/keys.json")
    p.set_defaults(fn=cmd_keys)

    p = sub.add_parser("taint", help="show or clear a session's taint; show exits 3 when tainted")
    p.add_argument("action", choices=["show", "clear"])
    p.add_argument("session", help="the session id the integration passes (Claude Code session_id, OpenCode sessionID, ...)")
    p.add_argument("--principal", help="for sessions seen by `warden serve` with auth on: the caller's key id")
    p.add_argument("--policy", help="policy file (for taint_ttl_s); default: the configured guard.json")
    p.set_defaults(fn=cmd_taint)

    p = sub.add_parser("testbed", help="run the test bed UI")
    p.add_argument("--host", default="127.0.0.1", help="loopback (default); anything else needs --token-file")
    p.add_argument("--port", type=int, default=8740)
    p.add_argument("--token-file", help="bearer token file (mode 0600), required for non-loopback binds")
    p.set_defaults(fn=cmd_testbed)

    args = ap.parse_args(argv)
    from . import telemetry
    telemetry.set_source({"testbed": "testbed", "serve": "serve"}.get(args.cmd, "cli"))
    # Text under inspection can hold lone surrogates or other unencodable characters; never crash on output.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    try:
        return args.fn(args)
    except (ValueError, OSError) as e:
        print(f"warden: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
