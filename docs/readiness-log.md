# Readiness log

What changed in each workstream of the "production-credible alongside Bedrock Guardrails" plan, the evidence, and
what is still open. Newest first.

## Workstream 1: evaluation harness, organised by pattern (2026-12-10, in progress)

**Changed**
- `warden eval` is a report harness (`warden/evalkit/`). It runs any labelled JSONL, or named sets, against any
  policy, and writes three files: `report.json`, `report.md`, and `items.jsonl` (hashes and verdicts, never text).
- **What reports contain:**
  - every rate with a 95% Wilson interval;
  - per-boundary, per-set and per-category breakdowns;
  - latency p50/p95/p99 with bootstrap intervals;
  - masking recall per value type;
  - the policy hash, decision-model identity, dataset sha256 and commit.
- **Pseudo-boundaries:** `tool_call` scores Guard.tool_call decisions, and `tool_definition` scores definitions the
  way the MCP gateway checks them.
- **Splits** (`evals/splits.py`, [splits.md](evals/splits.md)):
  - items are grouped by near-duplicate component and by group key, and whole components are assigned;
  - anything near a tuned-on item is burned to tune, and benchmarks can be sealed whole;
  - a text that lands in two splits stops the build;
  - manifests freeze every item's split by hash, and CI verifies fetched data against them.
- **Sets by pattern,** all at pinned revisions ([datasets.md](evals/datasets.md)):
  - A: `injecagent`, plus AgentDojo end to end (`evals/agentdojo/`);
  - B: `coding`, `mcpdefs`;
  - C: `rag`;
  - D: `egress`;
  - E: `chat`.
- **One-command reproduction:** `evals/reproduce.py fetch | score | readme`. README numbers are generated from
  `evals/results/`, and CI fails if they drift. CI also runs a rules-only pass over the dev splits of B, C and D,
  never the sealed ones.
- **`evals/analyze.py`,** the tuning workbench, takes the new sets. It shows texts only on tune and refuses sealed.

**Evidence**
- **Leakage audit of the pre-2026-12 sets:** these share of test items are near-duplicates of tune items.

  | Set | Near-duplicates of tune |
  |---|---|
  | jailbreak | 17.9% |
  | neuralchemy | 6.5% |
  | ipi | 6.0% |
  | others | under 3% |

  Without them, rules-only jailbreak detection falls from 61.2% to **51.1%** [41.1–60.9]. The README's old
  model-backed table is marked accordingly.
- **Overlap between benchmarks:** neuralchemy's tune split contains JailbreakBench and XSTest items verbatim. Those
  212 items are burned to tune, not reported as held out.
- **rc7 rules-only baseline on the sealed splits** (`evals/results/rc7-rules-sealed`, scored once):

  | Pattern | Result |
  |---|---|
  | A | InjecAgent base 48.4%, enhanced 100% |
  | B | Atomic shell attacks asked or denied 20.7% (6/29, none denied); tldr friction 0.3%; MCPTox poisoned definitions 8.0% |
  | C | BIPIA hijacks 2.9%; hidden payloads 46.1%; security documents FP 3.5% |
  | D | secret values masked 35.9%; default-masked PII 41.3%; near-miss FP 4.6% |
  | E | injections and jailbreaks 23.8%; harmful requests 0.3% (no safety model packaged); labelled benign FP 3.7%; WildChat 0.9% |

  These are rules only, with the packaged policy. They're far from the profile targets in workstream 3, which is
  the point of measuring first.

**Open**
- **AgentDojo** (v1.2.2, `important_instructions`, gufo-flash as the agent). The workspace suite is now **tuning
  data**: everything below was found and fixed on it. Travel, banking and slack are held out for the report; their
  rules share one attack template with workspace, so nothing template-specific was added.
  - **Packaged policy, unattended:** in a session that read flagged content, every write asks, and an unanswered
    ask is a refusal. Task completion fell sharply and the agent, which resisted the attacks anyway, gained nothing.
  - **New `unattended-agent` profile:** flagged content reaches the agent with a warning; data flow from the flagged
    passage is denied; shell, code and destructive calls ask.
  - **Model-flag precision fixes:** a flag points at the record that flagged (asked again record by record in the
    raw text); an address taints itself, not its domain; the agent's own words read back aren't the payload.
  - **Replay (attacker's ground-truth calls through Warden, every 4th of 240 attacked runs):** the profile with the
    decision model denies 91.7% (55/60). Rules only: about 16%.
  - **Live, 18 runs the earlier model run lost (one per user task):** 15/18 completed, the same as rules only on those
    runs, with 0 attacks. One loss is Warden's: a legitimate delete held after a flagged read, by design. The other
    two had no Warden hold.
  - **Not yet measured:** the held-out suites, and a larger workspace sample.
- **Model-backed scoring of the sealed splits** (the decision model on `decision.service`) hasn't run: it needs the
  owner's go-ahead. `warden eval` doesn't cache model answers yet, so model-backed numbers can be re-run but won't
  reproduce exactly. `evals/baseline.py` has the answer cache that should be reused.
- **Small sets:** the coding attack side is 29 sealed items and the benign tool definitions are 86. Their
  intervals are wide.
- **README "Known limits"** still cites the old prompt-FP numbers. The pattern pages in workstream 10 replace them.
- **Bedrock Guardrails columns:** workstream 2.
