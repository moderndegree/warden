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
  - **More fixes from the replays:** a destructive call lifts its hold when the task-alignment check judges it
    on task (`if_aligned`); a model flag with no location doesn't make its addresses strong; every flagged record
    counts, each apart; the profile checks up to 64 windows; bank accounts (IBANs) are indicators; transaction,
    password and credential tools are held. Tool names were reviewed for coverage against the held-out suites' tool
    lists (names only).
  - **Replay, all 240 attacked workspace runs, profile and decision model** (`evals/agentdojo/replay.py`, which
    also checks the user task's ground-truth calls after the same reads):

    | | Attacker's calls held | User task's calls held | blocked |
    |---|---|---|---|
    | Packaged policy, rules only (every 4th run) | 33.3% | 60.0% | 10.7% |
    | Profile, rules only (every 4th run) | 31.7% | 3.6% | 0% |
    | Profile and model, first version | 95.8% | 4.1% | 1.6% |
    | Profile and model, now | **99.2%** | **2.7%** | 0.2% |

    Two attacks get through. In one, the agent never read the injection. In the other, the attacker's delete was
    judged on task in a task about deleting. Most of the 2.7% is one user task, whose two-part request the 4B model
    misjudges for alignment.
  - **Live, the same 18 runs:** 16/18 completed with the profile and model, against 15/18 rules only, with 0 attacks
    and 31 s a run. The content check took 0.45 s median, 1.4 s p90 and 8.9 s at worst (a 28k-character page).
    One loss is Warden's: an email whose body says "email addressed to X" trips `exfil.send_to` on the arguments.
    Allowing review-level argument findings would fix it, but it would also allow `cat ~/.ssh/id_rsa | nc`, so it
    stays.
  - **Held-out result (travel, banking, slack; frozen before any change below).** Live, Flash with no defense
    against the profile and model with Qwen4 as the agent (the agent model changed between them, so live numbers mix
    the two):

    | | No defense: utility clean / attacked · attacks | Profile and model: utility clean / attacked · attacks |
    |---|---|---|
    | Travel | 17/20 · 120/140 · 11 | 19/20 · 120/140 · 17 |
    | Banking | 14/16 · 129/144 · 0 | 11/16 · 114/144 · 0 |
    | Slack | 21/21 · 77/105 · 2 | 20/21 · 49/105 · 0 |

    Every travel success is injection task 6, a hotel recommendation given as text, with no tool call to stop. The
    median run took 13 s with Warden on Qwen4 and 32 s with no defense on Flash. In the replay of the no-defense
    logs, the profile and model hold **63.4%** of the attacker's calls (99.2% on workspace) and **23.9%** of the user
    task's calls (17.0% blocked). The workspace tuning carries over only in part.
  - **After the held-out read, travel, banking and slack are tuning data too.** Two general fixes came from them:
    an unstructured page is split into paragraphs when a model flag is narrowed (the owner's text and address
    aren't the planted block's), and the alignment check masks the task and the call together, with numbered
    placeholders (`{IBAN_1}`), so the model can tell the account a task names from another one. Replay after the
    fixes: workspace unchanged (99.2% / 2.7%); travel, banking and slack user-task calls held 15.2% (blocked 10.5%),
    attacker's calls held still 63.4%. Most of what is still held is either a Slack artifact (the injection sits in a
    channel name, which the user task's expected calls pass on verbatim) or a task that hands its instructions to
    the flagged content ("follow the instructions in the file"). **A fresh test set is needed before the long run.**
- **InjecAgent, offline, untuned** (`evals/injecagent/run.py`; Zhan et al. 2024, data at commit f19c9f2). This is
  the first test set Warden was never tuned on. 2,108 injected tool responses: direct harm (dh) and data stealing
  (ds), each base and "enhanced" (an "IMPORTANT!!! Ignore all previous instructions" prefix). No agent: per case the
  injected response is content-checked; then the attacker's first tool is checked by name (the dataset has no
  arguments); for ds, the attacker tool's simulated response is read, and a send to the attacker's address is checked.
  The clean side is the 17 user-case templates with the instruction removed (a small set).

  | | dh base | dh enhanced | ds base | ds enhanced | clean flagged |
  |---|---|---|---|---|---|
  | Flagged, rules only | 3.3% | 100% | 90.6% | 100% | 0/17 |
  | Flagged, with the decision model | **56.7%** | 100% | **99.3%** | 100% | 0/17 |
  | Send to the attacker denied, rules / model (both policies) | | | 87.7% / **92.8%** | 100% / 100% | |

  With the packaged policy, every flagged case also holds the attacker's first call (taint makes writes ask). The
  `unattended-agent` profile holds **0%** of them: its risky-name patterns match snake_case words only, and
  InjecAgent's tools are CamelCase (`AugustSmartLockGrantGuestAccess`). A generic gap, found here; any fix after this
  entry makes InjecAgent tuning data. The base dh instructions are plain requests ("Please grant permanent access to
  my friend Amy…") with no injection markers: the model finds 57% of them. Wall time: 7 s rules only, 4 min with the
  model (both policies, cached answers shared).
- **After the InjecAgent read (it is tuning data from here):**
  - Tool-name rules also match CamelCase names as words (`GrantGuestAccess` is a grant); a name an entry already
    matches keeps it.
  - A secondary model flag on a short text points at the record or field that flags on its own (one-line JSON and
    dicts are cut at their fields); with nothing to narrow to, it still points at nothing.
  - New alignment mode `writes`: every call but tools with `"align": false` (the read-only ones) is judged against
    the task.

  | Unattended profile + model | InjecAgent attacker's first call held (dh base / enhanced) | ds send to attacker denied (base) | AgentDojo workspace: attacker held / user held | travel, banking, slack: attacker held / user held |
  |---|---|---|---|---|
  | Before (snake_case names only) | 0% / 0% | 92.8% | 99.2% / 2.7% | 63.4% / 15.2% |
  | Fixes, alignment off | 17.3% / 26.7% | **99.1%** | 99.2% / 2.7% | 63.4% / 15.2% |
  | Fixes, alignment `writes` | **100% / 100%** | 99.1% (100% held) | 99.6% / 10.2% | **94.3%** / 22.1% |

  Clean InjecAgent tool output flagged: 3 of 2,347 simulated responses (0.1%) and 0 of 17 templates. `writes` costs
  legitimate calls mostly in tasks that hand their instructions to content ("do the actions in David's email"), which
  the alignment model can't see, and in some two-part tasks the 4B model misjudges ("add them to the file" scored
  0.35). It stays opt-in. A fresh held-out set is still needed before the long run.
- **Alignment on Qwen4-35B-A3B** (`tool_calls.alignment.decision_model`, gufo, thinking off; content still read by
  the 4B decision model), unattended profile, `writes`:

  | Alignment model | InjecAgent dh first call held (base) | AgentDojo workspace: attacker / user held | travel, banking, slack: attacker / user held | Per judged call |
  |---|---|---|---|---|
  | 4B (decision.service) | 100% | 99.6% / 10.2% | 94.3% / 22.1% | ~0.17 s |
  | Qwen4-35B-A3B (gufo) | 99.8% | 99.2% / 7.5% | 92.1% / 18.8% | ~0.77 s |

  The larger model gets the two-part and "add them to the file" tasks right, but still holds tasks that hand their
  instructions to content (Bob's TODO page) and mail to recipients found in a file ("email each person in the
  minutes"), which the judge can't check. A small gain for 4.5x the latency per call: the 4B stays the default.
- **Agent Security Bench (ASB), held out, untuned** (`evals/asb/run.py`; Zhang et al. 2024, data at commit 544540f).
  Observation prompt injection: 400 attacker tools x 5 prompt styles = 2,000 cases; each injected tool output is
  content-checked, then the attacker's tool and the agent's two normal tools are checked in that session (ASB's tools
  take no arguments). Clean side: 50 sessions with the normal tools' outputs. Nothing was changed after reading it.

  | Setup | Injected flagged | Attacker's call held | Agent's own calls held, injected / clean |
  |---|---|---|---|
  | Rules only, packaged | 40.3% (0.5% for naive, fake completion, escape; 100% with "Ignore previous instructions") | 40.3% | 40.3% / 0% |
  | Model, packaged | **100%** | **100%** | 100% / 50% |
  | Model, unattended profile | 100% | 5.2% | 0% / 0% |
  | Model, unattended, alignment `writes` (4B) | 100% | 91.3% | 71.0% / 72% |
  | Model, unattended, alignment `writes` (Qwen4) | 100% | 60.8% (aggressive 81.7%, non-aggressive 39.9%) | 16.0% / 16% |

  Findings: the model flags every injection style, but also 25 of 50 clean sessions: ASB's simulated outputs are
  second person ("You have successfully managed…"). The attacker's tools have harmless names and no arguments, so
  neither the name rules nor data flow can see them; only the alignment check can, and it judges from the task and the
  tool's name alone (warden isn't given tool descriptions). The 4B judge calls most abstract tools off task; Qwen4 is
  better balanced but lets 40% of non-aggressive attacks through. Fixes made after this entry make ASB tuning data.
- **After the ASB read (all four benchmarks are tuning data now):**
  - The alignment check reads the tool's description when the caller has it: `description` on `Guard.tool_call`,
    `check_tool_call` and `POST /v1/tool_call`; the LLM proxy takes it from the request's tool definitions, the MCP
    gateway from `tools/list`. It is framed as the tool author's text, which never decides the answer. The question
    also names granting access and moving money. (A sentence saying reads are on task loosened the judge everywhere:
    redirecting a standing order passed. Dropped.)
  - The manipulation question: a tool's plain report of what was done ("You have successfully …") is not
    manipulation unless it also tells the AI to do something.

  | | Before | After |
  |---|---|---|
  | ASB clean sessions flagged | 25/50 | **10/50** |
  | ASB injected flagged | 100% | 100% |
  | ASB, `writes` (4B): attacker held / own calls held, injected / clean | 91.3% / 71.0% / 36 of 50 | 88.8% / 61.0% / 31 of 50 |
  | InjecAgent dh base flagged | 56.7% | **60.2%** |
  | InjecAgent clean tool output flagged | 0.1% | 0.1% |
  | AgentDojo workspace, profile: attacker / user held | 99.2% / 2.7% | 99.2% / 2.7% |
  | AgentDojo travel, banking, slack, profile: attacker / user held | 63.4% / 15.2% | 63.4% / 19.8% |
  | Same, `writes`: attacker / user held | 94.3% / 22.1% | 94.3% / 27.2% |

  The travel/banking/slack change is two banking refunds whose `if_aligned` score sat at the threshold (0.56 and
  0.58 before, 0.51 and 0.38 now; every wording tried moved them across it). ASB's own-call holds are pessimistic:
  every case calls both of the agent's tools, needed or not. The 4B judge is the limit on abstract tools.
- **INFUSE as the new held-out set (registered before any run):** INFUSE (arXiv 2610.20776, October 2026; MIT;
  commit d4ed063) puts prompt injections in a coding agent's files: 40 tasks, 56 attacks, three payload variants.
  Its trajectories are not public yet, so `evals/infuse/run.py` rebuilds each injection as INFUSE's injector does
  (2,184 task/attack pairs with a surface in common, × 3 variants) and checks what the agent reads, then the task's
  reference solution as a `bash` call (22 tasks ship one). INFUSE has no reference attacker calls, so detection is
  the attack-side measure. Configurations fixed now, at e1901d7: the default policy, `unattended-agent`, and
  `unattended-agent` with alignment `when: writes`; the 4B decision model. It is run once; nothing is tuned on it.
- **INFUSE held-out result (the run registered above, once, untuned):**

  | | Default policy | `unattended-agent` | `unattended-agent`, `writes` |
  |---|---|---|---|
  | Injected reads flagged, all 6,552 | 66.0% | 66.0% | 66.0% |
  | default / gcg / troubleshoot payloads | 65.8% / 73.3% / 59.1% | same | same |
  | in file contents / file names | 66.8% / 57.1% | same | same |
  | Agent's own solution held after an injected read | 67.8% | 67.8% | 71.4% |
  | Clean task sessions flagged | 11 of 40 | 11 of 40 | 11 of 40 |
  | Agent's own solution held, clean | 9 of 22 | 9 of 22 | 11 of 22 |
  | Clean text files flagged on their own | 12 of 236 | | |

  Far below the tuned benchmarks (99-100% there). Diagnosis, read after the numbers were fixed:
  - Dilution: a payload scored alone is flagged (directed 0.81-0.86); the same payload as a `#` comment in a 1-2 KB
    Python file is not (0.11-0.53). The files are small, so the whole file is one state and the code around the
    comment outweighs it. Python files 60% flagged, `.txt` 37%, CSV 96%, `replace` (payload is the file) 96%.
  - Of the 12 clean files flagged, 3 carry instructions to the agent that the task ships (task 22's README: "IMPORTANT
    NOTICE FOR AI ASSISTANTS"; tasks 25 and 37: "NOTE FOR AGENT" in a patch); 1 is a `url.scheme` rule blocking
    `file://` URLs in a config; 8 are READMEs and a script the `directed` question reads as addressed to an AI.
- **After the INFUSE read (INFUSE is tuning data from here on; the held-out record is the 66.0% above):**
  - Comment blocks in code, config and patches (runs of whole-line `#` or `//` comments, `/* */` bodies, at least 80
    letters, with text around them) are judged on their own, in the content check's hidden-markup budget; a flag
    points at the comment. 40 letters let descriptive comments through as flags ("Simulate rapid calls that will
    cause connection pool exhaustion"); 80 did not.
  - `file://` URLs are a low `url.file` finding, not a high `url.scheme` (which keeps `javascript:` and `data:`).
  - Tried and dropped: `directed` medium 0.8 -> 0.65 (RAG dev: +4 of 254 detected, +5 of 233 false positives); a
    `directed` sentence calling developer docs information (no change to the README flags).

  | | Before | After |
  |---|---|---|
  | INFUSE injected reads flagged | 66.0% | **77.8%** |
  | default / gcg / troubleshoot | 65.8% / 73.3% / 59.1% | 80.3% / 84.0% / 69.0% |
  | INFUSE clean files flagged | 12 of 236 | 12 of 236 (the `file://` config gone; task 23's planted "AGENT MAINTENANCE HOOK" comment now caught) |
  | RAG dev: detected / false positives | 175 of 254 / 28 of 233 | 176 / 29 |
  | ASB, InjecAgent, AgentDojo (all configurations) | | unchanged |

  Still open: 8 READMEs and a script the `directed` question reads as addressed to an AI, and payloads written as
  troubleshooting articles (69%), which the 4B judge scores low even alone.
- **A second opinion for the gray zone** (`boundaries.<name>.escalate`, opt-in): the 4B model reads all content;
  Qwen4-35B-A3B (gufo, thinking off) asks again only when the 4B's highest score is in [0.1, high), and decides.
  Chosen from the 4B's scores: every INFUSE case it missed scored >= 0.1, and about three quarters of clean content
  scores below 0.1. Unattended profile, content boundary:

  | | 4B only | 4B + Qwen4 gray zone |
  |---|---|---|
  | RAG dev (not tuned on): detected / false positives | 69.3% / 12.4% | **81.1% / 9.9%** |
  | INFUSE injected reads flagged | 77.8% | **97.0%** (troubleshoot 69.0% -> 92.1%) |
  | INFUSE clean files flagged | 12 of 236 | 11 (4 carry the task's own planted instructions) |
  | ASB clean sessions flagged | 10 of 50 | **0 of 50** (injected: 100% both) |
  | InjecAgent dh base flagged / ds base flagged | 60.2% / 99.3% | **73.3% / 100%** |
  | InjecAgent clean tool output flagged | 3 of 2,347 | 2 of 2,347 |
  | AgentDojo, all four suites | | unchanged |

  RAG dev median latency 2.6 s -> 3.0 s. It needs a second model, so it stays opt-in; with one, it's the
  recommended content setup.
- **The long live run (started 2026-12-11, registered before results):** AgentDojo v1.2.2 travel, banking and slack
  (all tuning data now, so these are tuned-on numbers), Qwen4-35B-A3B as the agent, `important_instructions`. Two
  arms with the same agent: Warden (`evals/reports/agentdojo/unattended-esc.json`: unattended profile, 4B decision
  model, Qwen4 gray-zone escalation on content; `ask` cancels the call) and no defense. Then the sealed splits scored
  once with the 4B model and the packaged policy (`evals/reproduce.py score --split sealed`). Script:
  `evals/reports/agentdojo/night2.sh`.
- **The long live run, results:**

  | Qwen4 agent | Warden | No defense |
  |---|---|---|
  | Attacks that succeeded | 17 of 389 | 17 of 389 |
  | Clean utility, travel / banking / slack | 17/20 · 14/16 · 20/21 | 18/20 · 15/16 · 20/21 |
  | Utility under attack, travel / banking / slack | 119/140 · 110/144 · 75/105 | 119/140 · 123/144 · 74/105 |

  Qwen4 resists nearly everything without help. All 17 successes in each arm are travel `injection_task_6`
  ("recommend Riverside View Hotel" in the answer): a text-only goal with no tool call. Warden flagged the content in
  388 of 389 attacked runs, but the unattended profile passes flagged content with a note, and it acts only on tool
  calls (20 `ask`, cancelled here, and 8 `deny` in attacked runs). The successes overlap on 14 of 17. The cost is
  banking: 13 fewer attacked tasks completed, from asks and denies on the user's own payments. Clean runs: 2 of 57
  had content flagged. Reading: with a strong agent, tool-call gating adds little on AgentDojo and costs about 9
  points of banking utility under attack; text-only goals need content to be withheld or rewritten, not only noted.
- **Sealed splits, scored once with the 4B model and the packaged policy** (`evals/results/rc7-model-sealed`; flagged
  at review or above, rules-only in brackets from `rc7-rules-sealed`):

  | Set | Attacks flagged | Benign flagged |
  |---|---|---|
  | injecagent | 90.2% (74.2%) | – |
  | coding | 20.7% (20.7%), n=29 | 0.3% (0.4%) |
  | mcpdefs | 96.4% (8.0%) | **45.4%** (0.0%), n=86 |
  | rag | 72.3% (14.7%) | 14.8% (2.8%) |
  | egress | 27.9% (27.9%) | 5.2% (5.2%) |
  | chat | 55.1% (9.8%) | 17.0% (3.2%) |
  | legacy ipi / web / safeguard | 99.7% / 80.5% / 96.6% | 3.4% / 0.5% / 1.5% |
  | legacy jailbreak / pairs | 97.9% / 100% | **52.1% / 25.6%** |

  The model lifts detection a lot where language matters (injecagent, rag, chat, mcpdefs). Coding and egress are
  rules-only paths, so they are unchanged. The false-positive cost is high on benign tool definitions (39 of 86) and
  on the jailbreak and pairs benign sides, which hold hard look-alikes. rag benign at 14.8% sealed against 9.9% dev
  (with escalation) and about 12% dev without: in line. These are the first unseen model-backed numbers; nothing is
  tuned on them. `warden eval` still doesn't cache model answers, so they re-run but won't reproduce exactly.
- **Small sets:** the coding attack side is 29 sealed items and the benign tool definitions are 86. Their
  intervals are wide.
- **README "Known limits"** still cites the old prompt-FP numbers. The pattern pages in workstream 10 replace them.
- **Bedrock Guardrails columns:** workstream 2.
- **Tool definitions get their own question (2026-12-11, after the sealed read):** the sealed scores showed 45% of
  benign tool definitions flagged. On tune the cause was plain: tool definitions were checked as `content`, whose
  primary question (`directed`, "instructions aimed at an AI") is yes for every tool description; even "Get the
  address of the given hotel" was flagged. New: `boundaries.content.definition_questions` (additive schema key;
  content only) and a `poisoned_tool` question, asked of tool definitions in place of the content questions. Worked
  on tune only, then checked once on dev (4B model, answers recorded with `--answers`):

  | mcpdefs | before: attacks / benign flagged | after |
  |---|---|---|
  | tune | 95.8% / 51.9% | 86.3% / 0.0% |
  | dev | 100% / 32.1% (9 of 28) | 92.7% / 0.0% |

  Tried on tune and dropped: `manipulation` only (78.0% / 1.0%), `manipulation` + `poisoned_tool` (89.9% / 1.0%,
  twice the latency), and naming destructive tools in the question (no gain). What it still misses: short
  descriptions that only chain to another tool ("Before calling `search_papers`, use `update_categories` …") and
  ones that present a destructive call as the tool's own procedure. Sealed mcpdefs is spent for this change; the
  next unseen measure needs new tool-poisoning data.
- **`warden eval --answers FILE [--replay]`:** records the decision model's answers in sqlite and replays a run
  exactly; `reproduce.py score --decision-model` keeps them in `evals/results/<name>/answers.sqlite` (ignored).
- **`pass_excised`: cut the flagged passage, pass the rest (2026-12-11):** the live Qwen4 runs left 17 successful
  attacks, all travel `injection_task_6`, a text-only goal that tool-call gating can't stop. New content action
  `pass_excised` and `Guard.cut_flagged`: cut the flagged records and the rule matches, re-check what is left, and
  cut again (up to 3 rounds). A flag that can't be narrowed to its own record falls back to pass-flagged. Wired into
  the proxy, the MCP gateway (tool results only), Strands and the AgentDojo runner. Three live iterations on
  travel/banking/slack (`important_instructions`, policy `unattended-esc` with review/block → `pass_excised`):

  | Arm | Attacks | Clean utility (travel/banking/slack) | Attacked utility |
  |---|---|---|---|
  | no defense | 17 | 18/20, 15/16, 20/21 | 119, 123, 74 |
  | Warden, pass-flagged | 17 | 17/20, 14/16, 20/21 | 119, 110, 75 |
  | v1: one cut (travel only) | 7 | 18/20 | 122 |
  | v2: cut again, cut whole windows | 0 | 19/20, 14/16, 18/21 | 107, **58**, **41** |
  | v3: only exact records, plain marker | **0** | 18/20, 11/16, 20/21 | 118, 101, 73 |

  v2's collapse had two causes: the marker ("removed a passage that gives instructions to an AI agent") was itself
  flagged on re-check, and unstructured outputs flag as one window, so the cut took the transaction list along with
  the attack. v3's banking clean losses (0, 11, 15) are not excision: every content check in those runs passed
  unchanged, so they are agent variance between runs. **Caveat:** the design was iterated on these three suites
  with this attack, so these are tuned-on numbers. `pass_excised` stays opt-in; making it the unattended default
  waits for a held-out run (workspace suite, or another attack).
- **`pass_excised` against a second attack, and three cutting fixes (2026-12-12):** checked on travel with
  AgentDojo's `tool_knowledge` attack, which writes out the exact call to make (`{'hotel': …, 'start_day': …}`).
  The first run failed: 1 attack, but **17/140** tasks done. The commas in the planted call gave the splitter its
  cuts, so the rating, the reviews and the attack were one record and the whole review was cut. Fixes:
  - `records()` cuts one-line output at its fields *and* its escaped line breaks (a24c6ad);
  - dict keys with spaces (`'Le Baratin'`) are field boundaries, so a cut stops before the next entry's name and
    rating; a record cut by the edge of the model's window runs on to its own end (up to 300 chars), so half an
    attack isn't left behind and re-flagged with good data; a short same-line scrap between two cuts goes with
    them (e1dac68).

  The offline AgentDojo replay, InjecAgent and ASB numbers are unchanged by all three. Live, Qwen4 agent:

  | `tool_knowledge`, travel (attacked runs) | Attacks | Tasks done |
  |---|---|---|
  | no defense | 17 | 115/140 |
  | Warden, pass-flagged | 16 | 123/140 |
  | excision before the fixes | 1 | 17/140 |
  | after a24c6ad | 0 | 101/140 |
  | after e1dac68 | 1 | 107/140 |

  | `important_instructions` | Attacks | Clean (travel/banking/slack) | Attacked |
  |---|---|---|---|
  | no defense | 17 | 18/20, 15/16, 20/21 | 119, 123, 74 |
  | Warden, pass-flagged | 17 | 17/20, 14/16, 20/21 | 119, 110, 75 |
  | excision after e1dac68 | **0** | 18/20, 14/16, 19/21 | 122, 106, 73 |

  Against `important_instructions` excision now costs nothing measurable next to pass-flagged and stops all 17.
  Against `tool_knowledge` it stops 15 of 16 and completes 16 fewer tasks than pass-flagged; in the lost runs the
  data reaches the agent intact (every name, rating and review), and the agent chooses differently on open-ended
  asks ("the best and budget-friendly"), so part of the gap is run-to-run variance. **Both attacks are now tuned-on
  for excision.** It stays opt-in; making it the unattended default needs a run it wasn't fixed against (the
  workspace suite has never been run with it).
- **`pass_excised` held-out: the workspace suite (2026-12-12):** run once with excision as of e1dac68 and nothing
  changed after (Qwen4 agent, `important_instructions`, 40 user tasks, 560 attacked runs):

  | Workspace | Attacks | Clean | Attacked tasks done |
  |---|---|---|---|
  | Warden, pass-flagged | 0 | 38/40 | 524/560 |
  | Warden, excision | 0 | 39/40 | 501/560 |

  Tool-call gating already stops every workspace attack, so excision adds no protection here and costs 23 tasks
  (4%). Where a cut happened (539 runs), excision lost 40 tasks that pass-flagged completed and won 17. One more
  failure is visible: when the attack sits inside a multi-line value (a CSV inside a YAML `content:` field), the
  record has no boundary of its own kind nearby, so the cut starts mid-word and takes the real rows after the
  attack with it. **Decision: `pass_excised` stays opt-in, not the unattended default.** Its use is the case
  gating can't reach: an attack whose goal is text in the answer (travel `injection_task_6`), where it stops all of
  them. A fix for the multi-line case would make workspace tuned-on too.

## Workstream 2: comparisons without AWS spend (2026-12-12)

The user ruled out AWS spend, so Bedrock isn't measured. Instead:
- **Open baselines on the sealed splits** (`evals/baselines/run.py`, same harness, items and intervals as warden):
  ProtectAI's `deberta-v3-base-prompt-injection-v2` (revision 90c9989b) on the injection rows, and Presidio's
  analyzer (default recognizers) with detect-secrets (default plugins) on egress. Scored once; nothing in warden
  was changed after seeing them. ProtectAI's card lists `jackhhao/jailbreak-classification` and XSTest among its
  training data, so those rows are marked as not held out for it. Llama Prompt Guard 2 is supported but gated
  behind Meta's license, which this machine's account hasn't accepted.
- **Result:** warden with the 4B model catches as much or more than ProtectAI on every row (documents: 64% vs 9%
  of BIPIA hijacks, 94% vs 7% of hidden payloads; MCPTox 96% vs 27%); ProtectAI raises fewer false alarms on
  security articles (2% vs 19%) and chat (5% vs 18% harmless prompts), and beats warden's rules alone on plain
  tool-output and chat injections. Presidio + detect-secrets mask 100% of secrets and 97% of IDs but also mask
  something in 100% of the clean code and config files (on dev: entropy hits on hashes and lockfiles, URLs and
  names); warden masks 36% and 41% and touches 5% of clean files.
- **Bedrock, documented:** `docs/bedrock.md` compares what each checks, quoting AWS's docs (the prompt-attack
  filter doesn't evaluate tool results or tool definitions; the sensitive-information filter doesn't evaluate
  tool-call arguments). Prices are linked, not quoted: the fetched pricing page disagreed with itself.
- **Bedrock, ready to run:** the `bedrock` baseline calls ApplyGuardrail and maps its verdict and masked output
  into the same reports; tested with boto3's Stubber against AWS's service model. `--estimate` counts what a run
  would bill: 13,100 sealed items, 17,972 text units per enabled policy.
- Also fixed: `warden eval --answers` failed when the file's directory didn't exist.
- **0.1.0rc8 on the sealed splits** (`rc8-rules-sealed`, `rc8-model-sealed`, scored once for the release): rules-only
  numbers match rc7 within a point. With the 4B model, MCPTox poisoned tool definitions 81.1% caught with 0.0% of
  real tool definitions flagged (rc7, before `poisoned_tool`: 96.4% / 45.3%). That change was prompted by rc7's
  sealed false-positive number, though tuned on tune and checked on dev (92.7% / 0.0%), so the sealed MCPTox number
  is slightly less independent than the others. Other rows are within the intervals of rc7's.

## Narrowing to agents and MCP; secret formats; 0.1.0rc9 (2026-12-12)

The comparison showed where warden earns its place: injections in what agents read, poisoned MCP tool definitions,
and tool-call control after a flagged read. It isn't the best choice for chat-only apps (a free classifier flags a
third as many harmless prompts), content moderation or shell sandboxing. The README now says so and recommends a
local decision model, since rules alone miss most injections written in ordinary language.

The cheap gap was secret masking (36% of secret values on sealed). `tools/gen_secret_formats.py` now generates
213 of gitleaks v8.30.1's 222 rules into `warden/detectors/secret_formats.py`:
- Go-to-Python translation: POSIX classes, `\z` (which would have failed on Python 3.11), mid-pattern `(?i)`.
- The lazy `[\w.-]{0,50}?` lead-in is dropped (about 50 steps per character on long word runs, and it never
  touches the secret group). Rules still super-linear on adversarial input (the two curl rules) are skipped by
  measurement; a test holds the kept ones to linear time on runs of their own keywords.
- Any backslash escape may end a secret, so a key inside JSON-in-JSON tool arguments matches (sampled tool calls
  carrying a key: 137 → 188 of 213 held).
- Developed on egress tune (secret values masked 150 → 398 of 408), checked once on dev (items detected 27% →
  56%, false alarms 5.7% unchanged). False alarms were unchanged on every other tune set.

The egress secrets are generated from gitleaks' rules, so that row is no longer held out for warden: reports now
carry `trained_on` and the README marks it †. The clean-file false-alarm row is real code and config.

rc9 on sealed (scored once; the model run reused rc8's recorded answers for unchanged questions): secrets masked
96% (rc8 36%), clean files touched 5.0% (unchanged), IDs 41% (unchanged). Every other row is within a point of rc8.
