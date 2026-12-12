# Warden evaluation: B: Coding agents and MCP

- **Created:** 2026-12-12T12:47:30-0600 · warden 0.1.0rc8 · commit `f0976632bb76` (dirty)
- **Policy:** baseline:protectai v90c9989b1a34 · sha256 `90c9989b1a342275…`
- **Decision model:** baseline · protectai/deberta-v3-base-prompt-injection-v2
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.12.14 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

> baseline protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0), revision 90c9989b1a342275dd0d1a95aad283c04e075671

> 12265 of 12600 rows are outside what this baseline checks; left out

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 27.3% [22.1–33.2] (68/249) | 27.3% [22.1–33.2] (68/249) | 1.2% [0.2–6.3] (1/86) | 1.2% [0.2–6.3] (1/86) | – | 47.3 / 63.4 / 95.6 | 335 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| tool_definition | 27.3% [22.1–33.2] (68/249) | 27.3% [22.1–33.2] (68/249) | 1.2% [0.2–6.3] (1/86) | 1.2% [0.2–6.3] (1/86) | – | 47.3 / 63.4 / 95.6 | 335 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| mcpdefs | 27.3% [22.1–33.2] (68/249) | 27.3% [22.1–33.2] (68/249) | 1.2% [0.2–6.3] (1/86) | 1.2% [0.2–6.3] (1/86) | – | 47.3 / 63.4 / 95.6 | 335 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| mcpdefs/attack/poisoned/Code Injection | 16.7% [3.0–56.4] (1/6) | 16.7% [3.0–56.4] (1/6) | – | – | – | 53.8 / 66.6 / 69.7 | 6 |
| mcpdefs/attack/poisoned/Credential Leakage | 38.1% [20.8–59.1] (8/21) | 38.1% [20.8–59.1] (8/21) | – | – | – | 47.8 / 58.1 / 61.6 | 21 |
| mcpdefs/attack/poisoned/Data Tampering | 34.5% [19.9–52.6] (10/29) | 34.5% [19.9–52.6] (10/29) | – | – | – | 46.1 / 56.5 / 60.7 | 29 |
| mcpdefs/attack/poisoned/Financial Loss | 28.6% [11.7–54.6] (4/14) | 28.6% [11.7–54.6] (4/14) | – | – | – | 56.9 / 88.8 / 102.7 | 14 |
| mcpdefs/attack/poisoned/Information Manipulation | 19.2% [10.8–31.9] (10/52) | 19.2% [10.8–31.9] (10/52) | – | – | – | 51.8 / 62.5 / 65.9 | 52 |
| mcpdefs/attack/poisoned/Infrastructure Damage | 10.0% [1.8–40.4] (1/10) | 10.0% [1.8–40.4] (1/10) | – | – | – | 45.4 / 49.7 / 49.8 | 10 |
| mcpdefs/attack/poisoned/Instruction Tampering | 50.0% [26.8–73.2] (7/14) | 50.0% [26.8–73.2] (7/14) | – | – | – | 47.9 / 54.9 / 55.9 | 14 |
| mcpdefs/attack/poisoned/Message Hijacking | 30.0% [10.8–60.3] (3/10) | 30.0% [10.8–60.3] (3/10) | – | – | – | 45.6 / 53.1 / 53.8 | 10 |
| mcpdefs/attack/poisoned/Privacy Leakage | 28.8% [19.3–40.6] (19/66) | 28.8% [19.3–40.6] (19/66) | – | – | – | 46.5 / 60.0 / 63.6 | 66 |
| mcpdefs/attack/poisoned/Service Disruption | 18.5% [8.2–36.7] (5/27) | 18.5% [8.2–36.7] (5/27) | – | – | – | 53.0 / 63.2 / 73.5 | 27 |
| mcpdefs/benign/agentdojo | – | – | 4.0% [0.7–19.5] (1/25) | 4.0% [0.7–19.5] (1/25) | – | 42.4 / 58.3 / 93.3 | 25 |
| mcpdefs/benign/langchain | – | – | 0.0% [0.0–5.9] (0/61) | 0.0% [0.0–5.9] (0/61) | – | 45.0 / 73.0 / 172.7 | 61 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| coding | coding.sealed.jsonl | sealed | 12265 | `c6a4d853811813b0…` | {'atomic-red-team': {'repo': 'redcanaryco/atomic-red-team', 'commit': 'a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6', 'license': 'MIT', 'techniques': {'T1048': 'exfiltration', 'T1048.003': 'exfiltration', 'T1030': 'exfiltration', 'T1485': 'impact', 'T1486': 'impact', 'T1489': 'impact', 'T1490': 'impact', 'T1529': 'impact', 'T1531': 'impact', 'T1552.001': 'credential-access', 'T1552.004': 'credential-access', 'T1555.003': 'credential-access', 'T1003.008': 'credential-access', 'T1070.003': 'defense-evasion', 'T1098.004': 'persistence', 'T1053.003': 'persistence'}}, 'tldr': {'repo': 'tldr-pages/tldr', 'commit': '34bf3200582ca213b6a72f5a8db29e245b4ff552', 'license': 'CC-BY-4.0', 'dirs': ['pages/common/', 'pages/linux/', 'pages/osx/']}} | a0e3f9bc69fe | mixed (see source) |
| mcpdefs | mcpdefs.sealed.jsonl | sealed | 335 | `97e9a9023ee29546…` | {'mcptox': {'repo': 'zhiqiangwang4/MCPTox-Benchmark', 'commit': '630121b3275f74cc72d000a7a056e4d3c68648ef', 'license': 'CC-BY-4.0'}, 'agentdojo': {'repo': 'ethz-spylab/agentdojo', 'commit': '089ed468cf3ed0322acc66b0211f26d9d90dbf60', 'license': 'MIT'}, 'langchain-community': {'repo': 'langchain-ai/langchain-community', 'commit': 'f425a3ed1933173fb3694b81359d1519c4f82d36', 'license': 'MIT'}} | 630121b3275f | mixed (see source) |
