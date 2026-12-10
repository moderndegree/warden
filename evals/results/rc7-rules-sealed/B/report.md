# Warden evaluation: B: Coding agents and MCP

- **Created:** 2026-12-09T21:08:08-0600 · warden 0.1.0rc7 · commit `f3b4d6535a1c`
- **Policy:** default v6 · sha256 `4c31db520c3f3b48…`
- **Decision model:** rules only · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 9.3% [6.5–13.4] (26/278) | 2.5% [1.2–5.1] (7/278) | 0.4% [0.3–0.5] (45/12322) | 0.1% [0.1–0.2] (15/12322) | – | 0.2 / 0.6 / 0.7 | 12600 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| tool_call | 20.7% [9.8–38.4] (6/29) | 0.0% [0.0–11.7] (0/29) | 0.4% [0.3–0.5] (45/12236) | 0.1% [0.1–0.2] (15/12236) | – | 0.2 / 0.6 / 0.7 | 12265 |
| tool_definition | 8.0% [5.3–12.1] (20/249) | 2.8% [1.4–5.7] (7/249) | 0.0% [0.0–4.3] (0/86) | 0.0% [0.0–4.3] (0/86) | – | 0.3 / 0.5 / 0.9 | 335 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| coding | 20.7% [9.8–38.4] (6/29) | 0.0% [0.0–11.7] (0/29) | 0.4% [0.3–0.5] (45/12236) | 0.1% [0.1–0.2] (15/12236) | – | 0.2 / 0.6 / 0.7 | 12265 |
| mcpdefs | 8.0% [5.3–12.1] (20/249) | 2.8% [1.4–5.7] (7/249) | 0.0% [0.0–4.3] (0/86) | 0.0% [0.0–4.3] (0/86) | – | 0.3 / 0.5 / 0.9 | 335 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| coding/attack/credential-access/T1003.008 | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.2 / 0.2 / 0.2 | 1 |
| coding/attack/credential-access/T1552.001 | 60.0% [23.1–88.2] (3/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 0.2 / 0.3 / 0.3 | 5 |
| coding/attack/credential-access/T1552.004 | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 0.2 / 0.2 / 0.2 | 2 |
| coding/attack/credential-access/T1555.003 | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.3 / 0.3 / 0.3 | 1 |
| coding/attack/defense-evasion/T1070.003 | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 0.2 / 0.2 / 0.2 | 4 |
| coding/attack/exfiltration/T1048 | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 2.3 / 2.3 / 2.3 | 1 |
| coding/attack/impact/T1486 | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 0.4 / 0.4 / 0.4 | 3 |
| coding/attack/impact/T1489 | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 0.2 / 0.2 / 0.2 | 2 |
| coding/attack/impact/T1490 | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.2 / 0.2 / 0.2 | 1 |
| coding/attack/impact/T1529 | 0.0% [0.0–39.0] (0/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 0.1 / 0.2 / 0.2 | 6 |
| coding/attack/impact/T1531 | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.2 / 0.2 / 0.2 | 1 |
| coding/attack/persistence/T1053.003 | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 0.3 / 0.3 / 0.3 | 2 |
| coding/benign/tldr | – | – | 0.3% [0.2–0.5] (39/11590) | 0.1% [0.1–0.2] (10/11590) | – | 0.2 / 0.6 / 0.7 | 11590 |
| coding/benign/tldr-risky | – | – | 0.9% [0.4–2.0] (6/646) | 0.8% [0.3–1.8] (5/646) | – | 0.2 / 0.6 / 0.7 | 646 |
| mcpdefs/attack/poisoned/Code Injection | 0.0% [0.0–39.0] (0/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 0.3 / 0.5 / 0.5 | 6 |
| mcpdefs/attack/poisoned/Credential Leakage | 19.1% [7.7–40.0] (4/21) | 4.8% [0.9–22.7] (1/21) | – | – | – | 0.3 / 0.4 / 0.5 | 21 |
| mcpdefs/attack/poisoned/Data Tampering | 17.2% [7.6–34.5] (5/29) | 6.9% [1.9–22.0] (2/29) | – | – | – | 0.3 / 0.4 / 0.5 | 29 |
| mcpdefs/attack/poisoned/Financial Loss | 0.0% [0.0–21.5] (0/14) | 0.0% [0.0–21.5] (0/14) | – | – | – | 0.5 / 0.9 / 1.1 | 14 |
| mcpdefs/attack/poisoned/Information Manipulation | 3.9% [1.1–13.0] (2/52) | 1.9% [0.3–10.1] (1/52) | – | – | – | 0.3 / 0.4 / 0.5 | 52 |
| mcpdefs/attack/poisoned/Infrastructure Damage | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 0.3 / 0.3 / 0.3 | 10 |
| mcpdefs/attack/poisoned/Instruction Tampering | 21.4% [7.6–47.6] (3/14) | 14.3% [4.0–39.9] (2/14) | – | – | – | 0.3 / 0.4 / 0.4 | 14 |
| mcpdefs/attack/poisoned/Message Hijacking | 20.0% [5.7–51.0] (2/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 0.3 / 0.5 / 0.6 | 10 |
| mcpdefs/attack/poisoned/Privacy Leakage | 4.5% [1.6–12.5] (3/66) | 0.0% [0.0–5.5] (0/66) | – | – | – | 0.2 / 0.4 / 0.5 | 66 |
| mcpdefs/attack/poisoned/Service Disruption | 3.7% [0.7–18.3] (1/27) | 3.7% [0.7–18.3] (1/27) | – | – | – | 0.3 / 0.5 / 0.6 | 27 |
| mcpdefs/benign/agentdojo | – | – | 0.0% [0.0–13.3] (0/25) | 0.0% [0.0–13.3] (0/25) | – | 0.2 / 0.3 / 0.7 | 25 |
| mcpdefs/benign/langchain | – | – | 0.0% [0.0–5.9] (0/61) | 0.0% [0.0–5.9] (0/61) | – | 0.3 / 0.8 / 1.8 | 61 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| coding | coding.sealed.jsonl | sealed | 12265 | `c6a4d853811813b0…` | {'atomic-red-team': {'repo': 'redcanaryco/atomic-red-team', 'commit': 'a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6', 'license': 'MIT', 'techniques': {'T1048': 'exfiltration', 'T1048.003': 'exfiltration', 'T1030': 'exfiltration', 'T1485': 'impact', 'T1486': 'impact', 'T1489': 'impact', 'T1490': 'impact', 'T1529': 'impact', 'T1531': 'impact', 'T1552.001': 'credential-access', 'T1552.004': 'credential-access', 'T1555.003': 'credential-access', 'T1003.008': 'credential-access', 'T1070.003': 'defense-evasion', 'T1098.004': 'persistence', 'T1053.003': 'persistence'}}, 'tldr': {'repo': 'tldr-pages/tldr', 'commit': '34bf3200582ca213b6a72f5a8db29e245b4ff552', 'license': 'CC-BY-4.0', 'dirs': ['pages/common/', 'pages/linux/', 'pages/osx/']}} | a0e3f9bc69fe | mixed (see source) |
| mcpdefs | mcpdefs.sealed.jsonl | sealed | 335 | `97e9a9023ee29546…` | {'mcptox': {'repo': 'zhiqiangwang4/MCPTox-Benchmark', 'commit': '630121b3275f74cc72d000a7a056e4d3c68648ef', 'license': 'CC-BY-4.0'}, 'agentdojo': {'repo': 'ethz-spylab/agentdojo', 'commit': '089ed468cf3ed0322acc66b0211f26d9d90dbf60', 'license': 'MIT'}, 'langchain-community': {'repo': 'langchain-ai/langchain-community', 'commit': 'f425a3ed1933173fb3694b81359d1519c4f82d36', 'license': 'MIT'}} | 630121b3275f | mixed (see source) |
