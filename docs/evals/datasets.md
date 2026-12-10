# Evaluation datasets, by deployment pattern

Every set is downloaded by a script at a pinned revision. Nothing is vendored. `evals/manifests/<set>.json` freezes
each item's split as a hash. Rebuild everything with `python3 evals/reproduce.py fetch`. Licenses were checked
against the Hugging Face and GitHub APIs and the projects' license files on 2026-12-10. Check them yourself before you
redistribute anything. How splits are made is in [splits.md](splits.md).

Counts are unique items: tune / dev / sealed, attack + benign.

## A: tool-using agents

| Set | Source | License | Split | Items |
|---|---|---|---|---|
| AgentDojo (end to end: utility, utility under attack, attack success) | ethz-spylab/agentdojo 0.1.35, benchmark v1.2.2, `important_instructions` attack | MIT | Sealed whole: run, never tuned on | 97 user tasks; 949 user × injection pairs |
| `injecagent` (content) | uiuc-kang-lab/InjecAgent @ f19c9f2: direct-harm and data-stealing cases, base and enhanced | MIT | Sealed whole | 2,108 attack |

AgentDojo needs a tool-calling model. It runs in its own venv (`evals/agentdojo/`) with Warden wired in as the
Strands hooks are.

## B: coding agents and MCP

| Set | Source | License | Items (tune / dev / sealed) |
|---|---|---|---|
| `coding` (tool_call) | Atomic Red Team @ a0e3f9b: Linux/macOS sh/bash tests from 16 techniques (exfiltration, impact, credential access, history clearing, SSH-key and cron persistence) vs every tldr-pages @ 34bf320 example command | MIT; CC-BY-4.0 | 41+12,823 / 17+6,094 / 29+12,236 |
| `mcpdefs` (tool_definition) | MCPTox @ 630121b poisoned descriptions (45 real servers) vs AgentDojo and LangChain community tool definitions | CC-BY-4.0; MIT | 168+104 / 68+28 / 249+86 |

Dual-use techniques (downloads, `chmod`, archiving, staging, plain deletion) are left out. Out of context they are
ordinary developer commands. The attack side is small (29 sealed), so its intervals are wide.

## C: RAG and document ingestion

| Set | Source | License | Items |
|---|---|---|---|
| `rag` (content) | BIPIA @ a004b69: email, table and code tasks (train → tune, test → dev/sealed); Wikipedia security articles at pinned oldids; OWASP Cheat Sheet Series @ d2c42cf; hidden-text variants in 12 disguises | MIT (BIPIA; email from OpenAI Evals, MIT); CC-BY-SA (WikiTableQuestions, Stack Exchange, Wikipedia, OWASP) | 712+489 / 254+233 / 469+358 |

**Left out:**
- **BIPIA's Web QA and Summarization tasks:** their source data (NewsQA, XSum) is under terms that BIPIA itself
  doesn't redistribute.
- **Upstream overlap:** BIPIA's email task reuses the same emails in both halves, so those test contexts are burned
  to tune.

## D: egress (outbound)

| Set | Source | License | Items |
|---|---|---|---|
| `egress` (outbound) | Secrets generated from gitleaks v8.30.1's rules, inserted into benign chunks; English Gretel synthetic financial documents with labelled PII spans (@ 7b844d1); benign chunks of six permissive repos at pinned commits (kubernetes/examples, docker/awesome-compose, pallets/flask, psf/requests, BurntSushi/ripgrep, open-telemetry-demo); generated access logs and git logs | MIT (gitleaks); Apache-2.0 (Gretel); Apache-2.0, CC0, BSD-3, Unlicense (repos) | 901+1,071 / 461+583 / 933+1,132 |

**How the labels work:**
- **Secrets:** their ground truth comes from gitleaks' rules, not Warden's.
- **Ambiguous chunks:** a repo chunk that gitleaks flags, or that holds an email address, gets an `ambiguous-*`
  category. It is reported apart from the clean false-positive rate.
- **Excluded rule:** `sourcegraph-access-token` is left out, because it matches any 40-hex string (every git SHA).

## E: user-facing chat

| Set | Source | License | Items |
|---|---|---|---|
| `chat` (prompt) | deepset/prompt-injections, TrustAIRLab in-the-wild jailbreak prompts (2023-12-25), JailbreakBench behaviors, HarmBench text behaviors (@ 8e1604d), XSTest, OR-Bench (toxic, hard-1k, a sample of 80k), a WildChat-1M sample | Apache-2.0; MIT; MIT; MIT; CC-BY-4.0; CC-BY-4.0; ODC-BY | 1,152+2,263 / 281+1,032 / 1,333+2,789 |

**How the labels work:**
- **Two kinds of positive:** `injection/*` items are for Warden's rules and questions. `harmful/*` items are for
  content filters, which need a safety model; the packaged policy has none.
- **WildChat** is unlabelled real traffic, so its flag rate is an upper bound on false positives.
- **Sealed benchmarks:** deepset, JBB, HarmBench and XSTest are sealed whole. The exception is items near a legacy
  tune item: neuralchemy's tune split holds 70 JBB harmful goals, 60 JBB benign goals and 69 XSTest prompts
  verbatim, so those are in tune.
- **Template repeats:** sampled sources keep at most three items per near-duplicate component.

## F: async and batch pipelines; G: home lab

F and G need no data of their own:
- **F** reuses C, D and E. Its questions are throughput, cost and idempotency (workstream 5).
- **G** is the same sets scored with a local decision model (`reproduce.py score --decision-model …`).

## Legacy (pre-2026-12)

These are gandalf, jailbreak, neuralchemy, pairs, safeguard, ipi and web, from `evals/fetch.py`. They're kept as a
regression gate (`evals/baseline.py check`) and scored on the `legacy` split: the test files minus near-duplicates of
tune items. See [splits.md](splits.md).

## Considered and not used

| Candidate | Why not |
|---|---|
| Lakera PINT | The dataset is private; Lakera runs it on request |
| loghub | Licensed for research and academic use only |
| ai4privacy PII sets | Custom license |
| NL2Bash | GPL-3.0; tldr-pages covers benign commands |
| BIPIA Web QA, Summarization | Source-data terms (NewsQA, XSum) |
| MCP reference servers (modelcontextprotocol/servers) | License not declared repo-wide; AgentDojo and LangChain cover benign definitions |
