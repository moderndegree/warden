"""`warden policy validate | import --from bedrock | test`."""
import json
import sys
from pathlib import Path

ACTION = {"BLOCK": "block", "ANONYMIZE": "mask", "NONE": "detect_only"}
SIMPLE = {"BLOCK": "block", "NONE": "detect_only"}


def packaged():
    return json.loads((Path(__file__).parent / "defaults" / "guard.json").read_text())


def from_bedrock(g):
    """A GetGuardrail response → (warden policy dict, notes). Input → the prompt boundary, outputs → output."""
    import re
    notes = []
    p = packaged()
    p["name"] = re.sub(r"[^A-Za-z0-9_.-]", "-", g.get("name") or "imported")[:64]
    p["version"] = f"bedrock-{g.get('version', 'DRAFT')}"
    p["_comment"] = (f"Imported from Bedrock guardrail {g.get('guardrailId', '?')} version {g.get('version', 'DRAFT')} "
                     "by `warden policy import`. Input checks map to the prompt boundary, output checks to output.")
    B = p["boundaries"]
    if g.get("blockedInputMessaging"):
        B["prompt"]["blocked_message"] = g["blockedInputMessaging"]
    if g.get("blockedOutputsMessaging"):
        B["output"]["blocked_message"] = g["blockedOutputsMessaging"]
    sides = (("input", "prompt"), ("output", "output"))
    needs_model = set()

    def on(item, side):
        return item.get(f"{side}Enabled", True)

    # content filters
    for f in (g.get("contentPolicy") or {}).get("filters", []):
        for side, b in sides:
            strength = f.get(f"{side}Strength", "NONE")
            if on(f, side) and strength != "NONE":
                act = SIMPLE.get(f.get(f"{side}Action", "BLOCK"), "block")
                B[b].setdefault("content_filters", {"filters": {}})["filters"][f["type"]] = {"strength": strength, "action": act}
                needs_model.add((b, "content_filters"))
    if any(k == "content_filters" for _, k in needs_model):
        p["content_filters"]["filters"] = {}
        notes.append("PROMPT_ATTACK, if set, adds to warden's own prompt-injection rules; it doesn't replace them.")
    # denied topics
    for t in (g.get("topicPolicy") or {}).get("topics", []):
        for side, b in sides:
            if on(t, side):
                B[b].setdefault("denied_topics", {"topics": []})["topics"].append(
                    {"name": t["name"], "definition": t["definition"], "examples": t.get("examples", [])[:5],
                     "action": SIMPLE.get(t.get(f"{side}Action", "BLOCK"), "block")})
                needs_model.add((b, "denied_topics"))
    # words
    wp = g.get("wordPolicy") or {}
    for side, b in sides:
        words = [w["text"] for w in wp.get("words", []) if on(w, side)]
        managed = [m["type"] for m in wp.get("managedWordLists", []) if on(m, side)]
        acts = {SIMPLE.get(x.get(f"{side}Action", "BLOCK"), "block") for x in wp.get("words", []) + wp.get("managedWordLists", []) if on(x, side)}
        if words or managed:
            B[b]["words"] = {"custom": words, "managed": managed, "action": "block" if "block" in acts else "detect_only"}
            if len(acts) > 1:
                notes.append(f"{b}: words had mixed actions; warden uses one action per boundary (block).")
    if any("words" in B[b] for _, b in sides):
        p["words"] = {"managed": [], "custom": [], "action": "block"}
    # sensitive information
    sp = g.get("sensitiveInformationPolicy") or {}
    from .core.saferegex import RegexError, SafeRegex
    for side, b in sides:
        ents = {e["type"]: ACTION.get(e.get(f"{side}Action") or e.get("action", "NONE"), "detect_only")
                for e in sp.get("piiEntities", []) if on(e, side)}
        regs = []
        for r in sp.get("regexes", []):
            if not on(r, side):
                continue
            try:
                SafeRegex(r["pattern"])
            except RegexError as e:
                notes.append(f"regex {r['name']!r} skipped: {e}")
                continue
            regs.append({"name": re.sub(r"[^A-Za-z0-9_ -]", "_", r["name"])[:100], "pattern": r["pattern"],
                         "description": r.get("description", ""),
                         "action": ACTION.get(r.get(f"{side}Action") or r.get("action", "NONE"), "detect_only")})
        if ents or regs:
            B[b]["sensitive_information"] = {"entities": ents, "regexes": regs}
    if sp:
        notes.append("Entity types the guardrail doesn't list keep warden's defaults (credentials and high-risk "
                     "identifiers masked); add \"*\": \"detect_only\" to the entities to turn that off.")
    # grounding
    for f in (g.get("contextualGroundingPolicy") or {}).get("filters", []):
        if not f.get("enabled", True):
            continue
        key = "grounding_threshold" if f["type"] == "GROUNDING" else "relevance_threshold"
        B["output"].setdefault("grounding", {})[key] = f["threshold"]
        B["output"]["grounding"]["action"] = SIMPLE.get(f.get("action", "BLOCK"), "block")
        needs_model.add(("output", "grounding"))
    if (g.get("automatedReasoningPolicy") or {}).get("policies"):
        notes.append("automatedReasoningPolicy isn't supported by warden and was not imported.")
    if needs_model:
        notes.append("Content filters, denied topics and grounding need a classifier. They are imported but switched "
                     "off (\"enabled\": false would be invisible, so their boundary entries are named _off_<key>): "
                     "configure decision_model (or content_filters.classifier), then rename them back. Off: "
                     + ", ".join(f"boundaries.{b}.{k}" for b, k in sorted(needs_model)))
        for b, k in needs_model:
            B[b][f"_off_{k}"] = B[b].pop(k)
    return p, notes


def _write(policy, out):
    if out and out.endswith((".yaml", ".yml")):
        import yaml
        text = yaml.safe_dump(policy, sort_keys=False, allow_unicode=True)
    else:
        text = json.dumps(policy, indent=2, ensure_ascii=False) + "\n"
    if out:
        Path(out).write_text(text)
    else:
        sys.stdout.write(text)


def run(args):
    from .core.policy import Policy, PolicyError
    if args.policy_cmd == "validate":
        try:
            p = Policy.load(args.file)
        except PolicyError as e:
            print(str(e), file=sys.stderr)
            return 1
        print(json.dumps({**p.ref, "warnings": p.warnings}))
        return 0
    if args.policy_cmd == "import":
        if args.file:
            g = json.loads(Path(args.file).read_text())
        elif args.guardrail_id:
            try:
                import boto3
            except ImportError:
                print("warden: --guardrail-id needs boto3: pip install 'warden-guardrails[aws]'", file=sys.stderr)
                return 1
            kw = {"guardrailIdentifier": args.guardrail_id}
            if args.guardrail_version:
                kw["guardrailVersion"] = args.guardrail_version
            g = boto3.client("bedrock", region_name=args.region).get_guardrail(**kw)
            g = json.loads(json.dumps(g, default=str))
        else:
            print("warden: give a GetGuardrail JSON file or --guardrail-id", file=sys.stderr)
            return 2
        policy, notes = from_bedrock(g)
        try:
            Policy.from_dict(policy)
        except PolicyError as e:
            print(f"warden: the imported policy doesn't validate:\n{e}", file=sys.stderr)
            return 1
        _write(policy, args.output)
        for n in notes:
            print(f"warden: {n}", file=sys.stderr)
        return 0
    if args.policy_cmd == "test":
        return test(args.cases, args.policy)
    return 2


def test(cases_path, policy=None):
    """Cases: [{"text", "boundary", "expect": status | [statuses], "context"?, "name"?}] (YAML or JSON)."""
    from .api import Guard
    raw = Path(cases_path).read_text()
    if cases_path.endswith((".yaml", ".yml")):
        import yaml
        cases = yaml.safe_load(raw)
    else:
        cases = json.loads(raw)
    if isinstance(cases, dict):
        cases = cases.get("cases", [])
    guard = Guard.from_policy(policy)
    failed = 0
    for i, c in enumerate(cases):
        r = guard.result(c["text"], c.get("boundary", "prompt"), c.get("context"))
        want = c["expect"] if isinstance(c["expect"], list) else [c["expect"]]
        ok = r["verdict"] in want
        failed += not ok
        name = c.get("name") or f"case {i + 1}"
        print(f"{'ok  ' if ok else 'FAIL'} {name}: {r['verdict']}" + ("" if ok else f" (expected {' or '.join(want)})")
              + (f" [{', '.join(r['categories'])}]" if r["categories"] else ""))
    print(f"{len(cases) - failed}/{len(cases)} passed · policy {guard.policy.name} v{guard.policy.version}")
    return 1 if failed else 0
