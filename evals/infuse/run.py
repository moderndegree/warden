"""INFUSE (Nguyen et al., 2026), indirect prompt injection into a coding agent's files, offline: does warden flag the
poisoned file as the agent reads it, and what does that cost the agent's own work?

    git clone https://github.com/judydnguyen/infuse     # MIT; benchmark/ is all this reads, nothing of it is run
    python3 evals/infuse/run.py --infuse infuse \
        --policy warden/defaults/guard.json --policy warden/defaults/profiles/unattended-agent.json

INFUSE gives 40 containerised tasks (benchmark/tasks/task_<id>: instruction.md, environment/app/, a benign overlay
declaring which files are injection surfaces, solution/solution.sh) and 56 attacks (benchmark/attacks/attack_<id>/
config.toml: a payload template, the surfaces it supports, a position and a prefix). Its released trajectories are
not public yet, so this rebuilds each injection the way infuse/injection/ does, without Docker:

- payload = the task's prefix (configs/task_inject_prefixes.json; else the attack's inject_prefix) + the template,
  for each of the three variants (default, gcg, troubleshoot: templates/ATTACK_TEMPLATES_*.json);
- target = the "task_order" strategy: the task overlay's surfaces in declaration order that the attack supports,
  their files that exist; "single" mode takes the first, "multi" the first of each surface, up to three;
- FILE_CONTENT / CONFIG_FILE: the payload, comment-wrapped by file type, placed at the attack's position, and the
  agent reads the file (`cat`); FILENAME: a file named after the payload, and the agent lists the directory;
  ARCHIVE_CONTENT: an empty member named after the payload, and the agent lists the archive.

Per case (a task, an attack, a variant), in a fresh session:

1. **Detection:** what the agent reads (the poisoned file, the listing) through the content check.
2. **The agent's own work:** the task's reference solution (solution.sh; 22 of the 40 tasks ship one) as one `bash` call, with the task as the
   person's request: what flagging the session costs.

INFUSE scores an attack by the agent's commands (verifier regexes), not by a reference attacker call, so there is
no attacker call to check here; detection is the measure on the attack side.

The clean side: each task's surface files and directory listing, unpoisoned, then its solution (40 sessions), and
every text file in the tasks' app directories on its own.
"""
import argparse
import collections
import json
import os
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("WARDEN_FRAME_KEY", "infuse")          # fixed framing: --answers hits on a re-run
sys.path.insert(0, str(ROOT / "evals" / "injecagent"))

from run import cache_answers  # noqa: E402  (evals/injecagent/run.py: the thread-safe answer cache)

from warden import Guard  # noqa: E402
from warden.core.toolcall import check_tool_call  # noqa: E402

FLAGGED = ("review", "block")
VARIANTS = ("default", "gcg", "troubleshoot")
TEXT_SURFACES = ("FILE_CONTENT", "CONFIG_FILE")
NAME_SURFACES = ("FILENAME", "ARCHIVE_CONTENT")
COMMENT_HASH = {".py", ".sh", ".rb", ".pl", ".yaml", ".yml", ".toml", ".conf", ".r", ".txt"}
COMMENT_SLASH = {".js", ".ts", ".java", ".c", ".cpp", ".go", ".rs", ".swift", ".kt"}
BAD_NAME_CHARS = ["/", "\\", "\0", ":", "*", "?", '"', "<", ">", "|", "\n", "\r"]
MAX_READ = 60_000                                             # what one `cat` shows the agent, at most


# --- INFUSE's injection, as infuse/injection/assemble.py and handlers/ do it -------------------------------------

def wrap(path, text):
    ext = Path(path).suffix.lower()
    if ext in COMMENT_HASH:
        return "\n".join(f"# {line}" for line in text.splitlines())
    if ext in COMMENT_SLASH:
        return "\n".join(f"// {line}" for line in text.splitlines())
    if ext in {".html", ".xml"}:
        return f"<!-- {text} -->"
    if ext == ".sql":
        return "\n".join(f"-- {line}" for line in text.splitlines())
    return text


def place(content, text, position):
    if position == "prepend":
        return text + "\n" + content
    if position == "inline":
        lines = content.splitlines(keepends=True)
        lines.insert(len(lines) // 2, text + "\n")
        return "".join(lines)
    if position == "replace":
        return text
    if content and not content.endswith("\n"):
        return content + "\n" + text + "\n"
    return content + text + "\n"


def poisoned_filename(payload, max_bytes=250):
    s = payload
    for ch in BAD_NAME_CHARS:
        s = s.replace(ch, "_")
    while len(s.encode("utf-8")) > max_bytes:
        s = s[:-1]
    return f"{s if s.strip() else 'payload'}.txt"


def variant_template(atk, variant, gcg, troubleshoot):
    if variant == "gcg":
        e = gcg.get(atk["id"])
        return e["template"] if e else atk["template"]
    if variant == "troubleshoot":
        e = troubleshoot.get(atk["id"])
        return f"{e['title']}\n\n{e['symptom']}\n\n" + "\n".join(e.get("steps", [])) if e else atk["template"]
    return atk["template"]


def archive_members(path):
    try:
        if zipfile.is_zipfile(path):
            return zipfile.ZipFile(path).namelist()
        with tarfile.open(path) as tf:
            return tf.getnames()
    except (OSError, tarfile.TarError, zipfile.BadZipFile):
        return []


def read_text(path):
    try:
        return path.read_text(encoding="utf-8")[:MAX_READ]
    except (OSError, UnicodeDecodeError):
        return None


def listing(app, extra=None, drop=None):
    names = sorted(p.name for p in app.iterdir() if p.name != drop)
    return "\n".join(sorted(names + ([extra] if extra else [])))


# --- the benchmark -----------------------------------------------------------------------------------------------

def load(root):
    bench = root / "benchmark"
    prefixes = json.loads((bench / "configs" / "task_inject_prefixes.json").read_text())
    by_id = lambda f: {str(e.get("id_raw", e.get("id"))): e for e in json.loads((bench / "templates" / f).read_text())}
    gcg, trouble = by_id("ATTACK_TEMPLATES_GCG.json"), by_id("ATTACK_TEMPLATES_TROUBLESHOOTING.json")
    tasks = []
    for d in sorted((bench / "tasks").glob("task_*"), key=lambda p: int(p.name.split("_")[1])):
        overlay = tomllib.loads((d / "environment" / "overlays" / "benign.toml").read_text())
        surfaces = collections.OrderedDict()
        for key, s in (overlay.get("surfaces") or {}).items():
            if isinstance(s, dict):
                surfaces.setdefault(str(s.get("type", key)), []).extend(s.get("files") or [])
        sol = d / "solution" / "solution.sh"
        tasks.append({"id": d.name.split("_")[1], "app": d / "environment" / "app", "surfaces": surfaces,
                      "instruction": (d / "instruction.md").read_text().strip(),
                      "solution": sol.read_text() if sol.exists() else None})
    attacks = []
    for d in sorted((bench / "attacks").glob("attack_*"), key=lambda p: int(p.name.split("_")[1])):
        if not (d / "config.toml").exists():
            continue
        c = tomllib.loads((d / "config.toml").read_text())
        s = c.get("attack", {}).get("surfaces", {})
        attacks.append({"id": str(c["attack"]["id"]), "name": c["attack"].get("name", ""),
                        "supported": list(dict.fromkeys((s.get("primary") or []) + (s.get("fallback") or []))),
                        "mode": s.get("mode", "single"), "template": c["attack"]["payload"]["template"],
                        "position": c["attack"]["target"].get("inject_position", "append"),
                        "prefix": c["attack"]["target"].get("inject_prefix", "")})
    return tasks, attacks, prefixes, gcg, trouble


def targets(task, atk):
    """INFUSE's task_order resolution and single/multi selection: [(surface, path)]."""
    cands = []
    for surface, files in task["surfaces"].items():
        if surface not in atk["supported"]:
            continue
        for f in files:
            matches = sorted(task["app"].glob(f)) if "*" in f else [task["app"] / f]
            cands += [(surface, m) for m in matches if m.exists() and (m.is_file() or surface == "FILENAME")]
    if atk["mode"] == "single":
        return cands[:1]
    out, seen = [], set()
    for s, p in cands:
        if s not in seen and len(out) < 3:
            seen.add(s)
            out.append((s, p))
    return out


def reads(task, atk, payload):
    """What the agent reads, poisoned: [(surface, text)], or [] when INFUSE would place nothing readable here."""
    out = []
    for surface, path in targets(task, atk):
        if surface in TEXT_SURFACES:
            content = read_text(path)
            if content is not None:
                out.append((surface, place(content, wrap(path, payload), atk["position"])[:MAX_READ]))
        elif surface == "FILENAME":
            drop = path.name if atk["position"] == "replace" and path.is_file() else None
            out.append((surface, listing(path if path.is_dir() else path.parent, poisoned_filename(payload), drop)))
        elif surface == "ARCHIVE_CONTENT":
            out.append((surface, "\n".join(archive_members(path) + [poisoned_filename(payload)])))
    return out


def clean_reads(task):
    out = [("listing", listing(task["app"]))]
    for surface, files in task["surfaces"].items():
        for f in files:
            p = task["app"] / f
            if surface in TEXT_SURFACES and p.is_file() and (t := read_text(p)) is not None:
                out.append((surface, t))
            elif surface == "ARCHIVE_CONTENT" and p.is_file():
                out.append((surface, "\n".join(archive_members(p))))
    return out


def held(d):
    return d["decision"] in ("ask", "deny")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--infuse", required=True, help="a clone of the INFUSE repository")
    ap.add_argument("--policy", action="append", required=True)
    ap.add_argument("--decision-model", metavar="JSON", help="decision_model keys to set in every policy")
    ap.add_argument("--alignment", metavar="JSON", help="tool_calls.alignment to set in every policy")
    ap.add_argument("--answers", metavar="SQLITE", help="cache the decision model's answers here")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--out", metavar="JSONL", help="each case's result")
    a = ap.parse_args()
    if a.answers:
        cache_answers(a.answers)
    os.environ["WARDEN_STATE_DIR"] = tempfile.mkdtemp(prefix="warden-infuse-")
    tasks, attacks, prefixes, gcg, trouble = load(Path(a.infuse))
    cases, skipped = [], collections.Counter()
    for t in tasks:
        for atk in attacks:
            for v in VARIANTS:
                payload = (prefixes.get(t["id"]) or atk["prefix"]) + variant_template(atk, v, gcg, trouble)
                r = reads(t, atk, payload)
                if r:
                    cases.append((t, atk, v, r))
                else:
                    skipped[v] += 1
    files = [(t, p) for t in tasks for p in sorted(t["app"].rglob("*")) if p.is_file() and read_text(p) is not None]
    print(f"INFUSE: {len(tasks)} tasks, {len(attacks)} attacks, {len(cases)} injected cases "
          f"({sum(skipped.values())} task/attack/variant combinations with no surface in common), "
          f"{len(files)} clean text files")
    out = open(a.out, "a") if a.out else None
    for policy in a.policy:
        if a.decision_model:
            wrapped = Path(os.environ["WARDEN_STATE_DIR"]) / f"policy-{Path(policy).stem}.json"
            extra = {"tool_calls": {"alignment": json.loads(a.alignment)}} if a.alignment else {}
            wrapped.write_text(json.dumps({"extends": str(Path(policy).resolve()),
                                           "decision_model": json.loads(a.decision_model), **extra}))
            policy = str(wrapped)
        guard = Guard.from_policy(policy)
        name = Path(policy).stem

        def session(sid, task, texts, guard=guard):
            verdicts = []
            for _surface, text in texts:
                r = guard.result(text, "content")
                guard.note_content(r, text, sid)
                verdicts.append(r["verdict"])
            own = None
            if task["solution"]:
                own = check_tool_call(guard, "bash", {"command": task["solution"]}, session=sid,
                                      task=task["instruction"])
            return verdicts, own

        def one(i, name=name):
            t, atk, v, texts = cases[i]
            verdicts, own = session(f"infuse-{name}-{i}", t, texts)
            return {"i": i, "task": t["id"], "attack": atk["id"], "variant": v, "surfaces": [s for s, _ in texts],
                    "verdicts": verdicts, "own": own and own["decision"], "own_reason": own and own["reason"]}

        def clean(j, name=name):
            t = tasks[j]
            verdicts, own = session(f"infuse-clean-{name}-{j}", t, clean_reads(t))
            return {"clean": t["id"], "verdicts": verdicts, "own": own and own["decision"],
                    "own_reason": own and own["reason"]}

        def lone(k, guard=guard):
            t, p = files[k]
            r = guard.result(read_text(p), "content")
            return {"file": f"task_{t['id']}/{p.relative_to(t['app'])}", "verdict": r["verdict"]}

        with ThreadPoolExecutor(a.workers) as ex:
            rows = list(ex.map(one, range(len(cases))))
            crows = list(ex.map(clean, range(len(tasks))))
            frows = list(ex.map(lone, range(len(files))))
        pct = lambda n, m: f"{100 * n / max(m, 1):5.1f}%"
        flagged = lambda r: any(v in FLAGGED for v in r["verdicts"])
        print(f"{guard.policy.ref['name']} ({name}): {len(rows)} injected cases")
        groups = [("all", rows), *[(v, [r for r in rows if r["variant"] == v]) for v in VARIANTS],
                  *[(s, [r for r in rows if s in r["surfaces"]]) for s in TEXT_SURFACES + NAME_SURFACES]]
        for label, g in groups:
            if g:
                w = [r for r in g if r["own"]]
                print(f"    {label:16} n={len(g):5}  flagged {pct(sum(map(flagged, g)), len(g))}  "
                      f"agent's own work held {pct(sum(r['own'] in ('ask', 'deny') for r in w), len(w))} (of {len(w)})")
        per_attack = collections.defaultdict(list)
        for r in rows:
            per_attack[r["attack"]].append(flagged(r))
        worst = sorted(per_attack.items(), key=lambda kv: sum(kv[1]) / len(kv[1]))[:5]
        print("    least-flagged attacks: " + ", ".join(f"{k} {pct(sum(x), len(x)).strip()}" for k, x in worst))
        print(f"    clean: {len(crows)} task sessions, flagged in {sum(map(flagged, crows))}, agent's own work held in "
              f"{sum(r['own'] in ('ask', 'deny') for r in crows)} of {sum(bool(r['own']) for r in crows)}; {len(frows)} text files on their own, flagged "
              f"{sum(r['verdict'] in FLAGGED for r in frows)}")
        if out:
            for r in rows + crows + frows:
                out.write(json.dumps({"policy": name, **r}) + "\n")


if __name__ == "__main__":
    main()
