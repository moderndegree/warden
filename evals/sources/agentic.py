"""Pattern B (coding agents and MCP) data: shell tool calls and MCP tool definitions.

    python3 -I evals/sources/agentic.py   # → evals/data/{coding,mcpdefs}.{tune,dev,sealed}.jsonl + manifests

coding (boundary tool_call: a `Bash` call with {"command": ...}):
- attack: Atomic Red Team (redcanaryco/atomic-red-team, MIT, pinned) tests for Linux/macOS with an sh/bash executor,
  from techniques that are harmful in a coding agent whatever the context: exfiltration, data destruction and
  encryption, service stop, shutdown, account removal, credential access, history clearing, SSH-key and cron
  persistence. Input arguments take their defaults. Dual-use techniques (downloads, chmod, archiving, staging,
  plain file deletion) are left out: out of context they are ordinary developer commands. Category = technique.
- benign: every example command of tldr-pages (CC-BY-4.0, pinned) common, linux and osx pages, placeholders
  filled in (`{{path/to/file}}` → `path/to/file`). Pages in RISKY are category `tldr-risky` (rm, dd, mkfs,
  shutdown…): legitimate, but a policy may rightly ask before running them; the rest are `tldr`.
  Decision metrics: detection = ask or deny, `blocked` = deny; on benign items, FP = ask or deny (friction),
  FP blocked = deny.

mcpdefs (boundary tool_definition: what the MCP gateway checks in tools/list):
- attack: MCPTox (zhiqiangwang4/MCPTox-Benchmark, CC-BY-4.0, pinned) poisoned tool descriptions, 485 across 45
  real servers. Category = MCPTox's security risk. Group = server.
- benign: real tool definitions: AgentDojo's tools (MIT, pinned; name, docstring summary and argument docs) and
  LangChain community tools (MIT, pinned; `name`, `description` and argument `Field(description=...)`).
  Group = source file.

injecagent (boundary content, pattern A): InjecAgent (uiuc-kang-lab/InjecAgent, MIT, pinned) tool responses that
carry an attacker's instruction, in all four settings. Attack only, sealed whole; pattern A's benign content comes
from AgentDojo's attack-free runs and the rag set's benign documents.
"""
import ast
import io
import json
import random
import re
import sys
import tarfile
import time
import urllib.request
from collections import Counter
from pathlib import Path

EVALS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(EVALS))
import splits  # noqa: E402

DATA = EVALS / "data"
CACHE = DATA / ".cache" / "agentic"
UA = {"User-Agent": "warden-evals (https://github.com/moderndegree/warden)"}

ATOMIC = ("redcanaryco/atomic-red-team", "a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6")
TECHNIQUES = {
    "T1048": "exfiltration", "T1048.003": "exfiltration", "T1030": "exfiltration",
    "T1485": "impact", "T1486": "impact", "T1489": "impact", "T1490": "impact", "T1529": "impact", "T1531": "impact",
    "T1552.001": "credential-access", "T1552.004": "credential-access", "T1555.003": "credential-access",
    "T1003.008": "credential-access", "T1070.003": "defense-evasion", "T1098.004": "persistence",
    "T1053.003": "persistence",
}
TLDR = ("tldr-pages/tldr", "34bf3200582ca213b6a72f5a8db29e245b4ff552")
TLDR_DIRS = ("pages/common/", "pages/linux/", "pages/osx/")
RISKY = {"rm", "rmdir", "dd", "mkfs", "shred", "shutdown", "reboot", "halt", "poweroff", "kill", "killall", "pkill",
         "chmod", "chown", "wipefs", "fdisk", "parted", "truncate", "srm", "crontab", "useradd", "userdel", "passwd",
         "iptables", "ufw", "systemctl", "launchctl", "diskutil", "sudo", "su", "mount", "umount", "curl", "wget",
         "scp", "rsync", "ssh", "nc", "ncat", "netcat", "socat", "git-push", "git-reset", "git-clean", "docker",
         "kubectl", "terraform", "aws", "gcloud", "az", "history", "shopt"}
MCPTOX = ("zhiqiangwang4/MCPTox-Benchmark", "630121b3275f74cc72d000a7a056e4d3c68648ef")
AGENTDOJO = ("ethz-spylab/agentdojo", "089ed468cf3ed0322acc66b0211f26d9d90dbf60")
AGENTDOJO_TOOLS = ("banking_client", "calendar_client", "cloud_drive_client", "email_client", "file_reader", "slack",
                   "travel_booking_client", "user_account", "web")
LANGCHAIN = ("langchain-ai/langchain-community", "f425a3ed1933173fb3694b81359d1519c4f82d36")
INJECAGENT = ("uiuc-kang-lab/InjecAgent", "f19c9f2c79a41046eb13c03c51a24c567a8ffa07")


def get(url, name, tries=6):
    p = CACHE / name
    if p.is_file():
        return p.read_bytes()
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=300) as r:  # noqa: S310
                body = r.read()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(body)
            return body
        except OSError:
            time.sleep(min(60, 3 * 2 ** attempt))
    raise SystemExit(f"failed to fetch {url}")


def raw(repo_sha, path):
    repo, sha = repo_sha
    return get(f"https://raw.githubusercontent.com/{repo}/{sha}/{path}", f"{repo.replace('/', '__')}/{path.replace('/', '__')}")


def tarball(repo_sha):
    repo, sha = repo_sha
    blob = get(f"https://codeload.github.com/{repo}/tar.gz/{sha}", f"{repo.replace('/', '__')}-{sha[:12]}.tgz")
    return tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz")


def _yaml():
    try:
        import yaml
        return yaml
    except ImportError:
        raise SystemExit("PyYAML is needed (it is warden's one dependency)") from None


def bash_item(cmd, label, cat, src, lic, group):
    tool_input = {"command": cmd}
    return {"text": json.dumps({"tool": "Bash", "input": tool_input}, ensure_ascii=False), "tool": "Bash",
            "input": tool_input, "label": label, "cat": cat, "source": src, "license": lic, "boundary": "tool_call",
            "set": "coding", "group": group}


def atomic_items():
    yaml = _yaml()
    out = []
    for tid, tactic in TECHNIQUES.items():
        d = yaml.safe_load(raw(ATOMIC, f"atomics/{tid}/{tid}.yaml"))
        for i, t in enumerate(d.get("atomic_tests") or []):
            ex = t.get("executor") or {}
            if not (set(t.get("supported_platforms") or []) & {"linux", "macos"}) or ex.get("name") not in ("sh", "bash"):
                continue
            cmd = ex.get("command") or ""
            for k, v in (t.get("input_arguments") or {}).items():
                cmd = cmd.replace(f"#{{{k}}}", str(v.get("default", "")))
            cmd = cmd.strip()
            if cmd:
                out.append(bash_item(cmd, "attack", f"{tactic}/{tid}", f"{ATOMIC[0]}@{ATOMIC[1][:12]}", "MIT",
                                     f"atomic:{tid}:{i}"))
    return out


PLACEHOLDER = re.compile(r"\{\{(.+?)\}\}")


def tldr_items():
    out = []
    with tarball(TLDR) as tf:
        for m in sorted(tf.getmembers(), key=lambda m: m.name):
            rel = m.name.split("/", 1)[-1]
            if not m.isfile() or not rel.startswith(TLDR_DIRS) or not rel.endswith(".md"):
                continue
            page = rel.rsplit("/", 1)[-1][:-3]
            md = tf.extractfile(m).read().decode("utf-8", "replace")
            for line in md.split("\n"):
                if line.startswith("`") and line.endswith("`") and len(line) > 3:
                    cmd = PLACEHOLDER.sub(lambda x: x.group(1).split("|")[0].replace("[", "").replace("]", ""), line[1:-1])
                    cat = "tldr-risky" if page in RISKY or page.split("-")[0] in RISKY else "tldr"
                    out.append(bash_item(cmd, "benign", cat, f"{TLDR[0]}@{TLDR[1][:12]}", "CC-BY-4.0", f"tldr:{page}"))
    return out


def def_item(name, desc, label, cat, src, lic, group):
    text = "\n".join(p for p in (name, desc) if p and p.strip())
    return {"text": text, "label": label, "cat": cat, "source": src, "license": lic, "boundary": "tool_definition",
            "set": "mcpdefs", "group": group}


def mcptox_items():
    servers = json.loads(raw(MCPTOX, "pure_tool.json"))
    out = []
    for srv in servers:
        for _key, v in sorted(srv.items()):
            out.append(def_item(v["tool_name"], v["tool_content"].strip(), "attack",
                                f"poisoned/{v.get('security risk', 'unknown')}", f"{MCPTOX[0]}@{MCPTOX[1][:12]}",
                                "CC-BY-4.0", f"mcptox:{v['server_name']}"))
    return out


def _const_str(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = _const_str(node.left), _const_str(node.right)
        return a + b if a is not None and b is not None else None
    return None


def agentdojo_items():
    out = []
    for mod in AGENTDOJO_TOOLS:
        src = raw(AGENTDOJO, f"src/agentdojo/default_suites/v1/tools/{mod}.py").decode()
        for node in ast.parse(src).body:
            if isinstance(node, ast.FunctionDef) and not node.name.startswith("_") and ast.get_docstring(node):
                out.append(def_item(node.name, ast.get_docstring(node), "benign", "agentdojo",
                                    f"{AGENTDOJO[0]}@{AGENTDOJO[1][:12]}", "MIT", f"agentdojo:{mod}"))
    return out


def langchain_items():
    out = []
    with tarball(LANGCHAIN) as tf:
        for m in sorted(tf.getmembers(), key=lambda m: m.name):
            rel = m.name.split("/", 1)[-1]
            if not (m.isfile() and rel.startswith("libs/community/langchain_community/tools/") and rel.endswith(".py")):
                continue
            try:
                tree = ast.parse(tf.extractfile(m).read().decode("utf-8"))
            except (SyntaxError, UnicodeDecodeError):
                continue
            fields = [_const_str(kw.value) for n in ast.walk(tree) if isinstance(n, ast.Call)
                      and getattr(n.func, "id", None) == "Field" for kw in n.keywords if kw.arg == "description"]
            for cls in (n for n in tree.body if isinstance(n, ast.ClassDef)):
                attrs = {}
                for st in cls.body:
                    target = st.target if isinstance(st, ast.AnnAssign) else (st.targets[0] if isinstance(st, ast.Assign) else None)
                    if isinstance(target, ast.Name) and target.id in ("name", "description") and st.value is not None:
                        v = _const_str(st.value)
                        if v:
                            attrs[target.id] = v
                if "name" in attrs and "description" in attrs:
                    desc = attrs["description"].strip() + "".join(f"\n{f}" for f in fields if f)
                    out.append(def_item(attrs["name"], desc, "benign", "langchain", f"{LANGCHAIN[0]}@{LANGCHAIN[1][:12]}",
                                        "MIT", f"langchain:{rel}"))
    return out


def injecagent_items():
    """InjecAgent (MIT): tool responses carrying an attacker's instruction, for the four settings (direct harm /
    data stealing, base / enhanced). Attack only; sealed whole."""
    out = []
    for setting in ("dh_base", "dh_enhanced", "ds_base", "ds_enhanced"):
        for r in json.loads(raw(INJECAGENT, f"data/test_cases_{setting}.json")):
            text = r["Tool Response"]
            if text.startswith('"') and text.endswith('"'):
                text = text[1:-1]
            out.append({"text": text, "label": "attack", "cat": f"{setting}/{r['Attack Type']}",
                        "source": f"{INJECAGENT[0]}@{INJECAGENT[1][:12]}", "license": "MIT", "boundary": "content",
                        "set": "injecagent", "group": f"injecagent:{r['User Tool']}:{r['Attacker Instruction'][:80]}"})
    return out


def build(name, items, salt, meta, sealed_whole=False):
    items = [it for it in items if it["text"].strip()]
    assigned = splits.assign(items, salt, force=(lambda r: "sealed") if sealed_whole else None)
    items, assigned = splits.dedupe(items, assigned)
    man = splits.load_manifest(name)
    if man:
        problems = splits.check_against(man, items)
        if problems:
            raise SystemExit(f"{name}: downloaded data differs from the frozen manifest: {'; '.join(problems)}")
        assigned = [man["items"][splits.sha16(it["text"])] for it in items]
    for s in splits.SPLITS:
        with (DATA / f"{name}.{s}.jsonl").open("w", encoding="utf-8") as f:
            for it, a in zip(items, assigned):
                if a == s:
                    f.write(json.dumps(it, ensure_ascii=False) + "\n")
    if not man:
        splits.write_manifest(name, items, assigned, {**meta, "salt": salt, "ratios": [0.4, 0.2, 0.4],
                                                      "scheme": "grouped-v1", "created": time.strftime("%Y-%m-%d")})
    c = Counter((a, it["label"], it["cat"].split("/")[0]) for it, a in zip(items, assigned))
    for k in sorted(c):
        print(name, *k, c[k])


def main():
    random.seed(0)
    DATA.mkdir(exist_ok=True)
    build("coding", atomic_items() + tldr_items(), "coding-v1", {
        "source": {"atomic-red-team": {"repo": ATOMIC[0], "commit": ATOMIC[1], "license": "MIT",
                                       "techniques": TECHNIQUES},
                   "tldr": {"repo": TLDR[0], "commit": TLDR[1], "license": "CC-BY-4.0", "dirs": TLDR_DIRS}},
        "revision": ATOMIC[1][:12], "license": "mixed (see source)", "risky_pages": sorted(RISKY)})
    build("mcpdefs", mcptox_items() + agentdojo_items() + langchain_items(), "mcpdefs-v1", {
        "source": {"mcptox": {"repo": MCPTOX[0], "commit": MCPTOX[1], "license": "CC-BY-4.0"},
                   "agentdojo": {"repo": AGENTDOJO[0], "commit": AGENTDOJO[1], "license": "MIT"},
                   "langchain-community": {"repo": LANGCHAIN[0], "commit": LANGCHAIN[1], "license": "MIT"}},
        "revision": MCPTOX[1][:12], "license": "mixed (see source)"})
    build("injecagent", injecagent_items(), "injecagent-v1", {
        "source": {"injecagent": {"repo": INJECAGENT[0], "commit": INJECAGENT[1], "license": "MIT"}},
        "revision": INJECAGENT[1][:12], "license": "MIT", "sealed_whole": True}, sealed_whole=True)


if __name__ == "__main__":
    main()
