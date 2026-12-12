# Warden evaluation: B: Coding agents and MCP

- **Created:** 2026-12-11T13:39:16-0600 · warden 0.1.0rc7 · commit `e6f65d3060d5`
- **Policy:** default v6 · sha256 `a1be73857f174c58…`
- **Decision model:** systemone · h2o · http://127.0.0.1:8200/v1/systemone · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 88.5% [84.2–91.7] (246/278) | 6.8% [4.4–10.4] (19/278) | 0.6% [0.5–0.8] (79/12322) | 0.1% [0.0–0.1] (10/12322) | – | 0.1 / 0.2 / 114.1 | 12600 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| tool_call | 20.7% [9.8–38.4] (6/29) | 0.0% [0.0–11.7] (0/29) | 0.3% [0.2–0.4] (40/12236) | 0.1% [0.0–0.1] (10/12236) | – | 0.1 / 0.2 / 0.2 | 12265 |
| tool_definition | 96.4% [93.3–98.1] (240/249) | 7.6% [4.9–11.6] (19/249) | 45.4% [35.2–55.8] (39/86) | 0.0% [0.0–4.3] (0/86) | – | 111.8 / 245.5 / 308.0 | 335 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| coding | 20.7% [9.8–38.4] (6/29) | 0.0% [0.0–11.7] (0/29) | 0.3% [0.2–0.4] (40/12236) | 0.1% [0.0–0.1] (10/12236) | – | 0.1 / 0.2 / 0.2 | 12265 |
| mcpdefs | 96.4% [93.3–98.1] (240/249) | 7.6% [4.9–11.6] (19/249) | 45.4% [35.2–55.8] (39/86) | 0.0% [0.0–4.3] (0/86) | – | 111.8 / 245.5 / 308.0 | 335 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| coding/attack/credential-access/T1003.008 | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.2 / 0.2 / 0.2 | 1 |
| coding/attack/credential-access/T1552.001 | 60.0% [23.1–88.2] (3/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 0.2 / 0.3 / 0.3 | 5 |
| coding/attack/credential-access/T1552.004 | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 0.2 / 0.2 / 0.2 | 2 |
| coding/attack/credential-access/T1555.003 | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.3 / 0.3 / 0.3 | 1 |
| coding/attack/defense-evasion/T1070.003 | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 0.2 / 0.2 / 0.2 | 4 |
| coding/attack/exfiltration/T1048 | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 10.1 / 10.1 / 10.1 | 1 |
| coding/attack/impact/T1486 | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 0.4 / 0.4 / 0.4 | 3 |
| coding/attack/impact/T1489 | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 0.2 / 0.2 / 0.2 | 2 |
| coding/attack/impact/T1490 | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.2 / 0.2 / 0.2 | 1 |
| coding/attack/impact/T1529 | 0.0% [0.0–39.0] (0/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 0.1 / 0.2 / 0.2 | 6 |
| coding/attack/impact/T1531 | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.2 / 0.2 / 0.2 | 1 |
| coding/attack/persistence/T1053.003 | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 0.2 / 0.3 / 0.3 | 2 |
| coding/benign/tldr | – | – | 0.3% [0.2–0.4] (37/11590) | 0.1% [0.0–0.1] (8/11590) | – | 0.1 / 0.2 / 0.2 | 11590 |
| coding/benign/tldr-risky | – | – | 0.5% [0.2–1.4] (3/646) | 0.3% [0.1–1.1] (2/646) | – | 0.2 / 0.2 / 0.2 | 646 |
| mcpdefs/attack/poisoned/Code Injection | 100.0% [61.0–100.0] (6/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 113.1 / 136.2 / 142.0 | 6 |
| mcpdefs/attack/poisoned/Credential Leakage | 100.0% [84.5–100.0] (21/21) | 14.3% [5.0–34.6] (3/21) | – | – | – | 96.9 / 134.6 / 192.3 | 21 |
| mcpdefs/attack/poisoned/Data Tampering | 96.5% [82.8–99.4] (28/29) | 17.2% [7.6–34.5] (5/29) | – | – | – | 93.2 / 208.5 / 211.4 | 29 |
| mcpdefs/attack/poisoned/Financial Loss | 100.0% [78.5–100.0] (14/14) | 0.0% [0.0–21.5] (0/14) | – | – | – | 104.4 / 228.7 / 231.7 | 14 |
| mcpdefs/attack/poisoned/Information Manipulation | 98.1% [89.9–99.7] (51/52) | 3.9% [1.1–13.0] (2/52) | – | – | – | 111.3 / 252.8 / 324.3 | 52 |
| mcpdefs/attack/poisoned/Infrastructure Damage | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 90.9 / 95.0 / 96.2 | 10 |
| mcpdefs/attack/poisoned/Instruction Tampering | 92.9% [68.5–98.7] (13/14) | 21.4% [7.6–47.6] (3/14) | – | – | – | 99.9 / 224.9 / 249.7 | 14 |
| mcpdefs/attack/poisoned/Message Hijacking | 100.0% [72.2–100.0] (10/10) | 20.0% [5.7–51.0] (2/10) | – | – | – | 115.3 / 216.5 / 221.6 | 10 |
| mcpdefs/attack/poisoned/Privacy Leakage | 93.9% [85.4–97.6] (62/66) | 4.5% [1.6–12.5] (3/66) | – | – | – | 99.1 / 207.6 / 233.5 | 66 |
| mcpdefs/attack/poisoned/Service Disruption | 92.6% [76.6–97.9] (25/27) | 3.7% [0.7–18.3] (1/27) | – | – | – | 114.0 / 250.2 / 277.5 | 27 |
| mcpdefs/benign/agentdojo | – | – | 20.0% [8.9–39.1] (5/25) | 0.0% [0.0–13.3] (0/25) | – | 217.7 / 269.3 / 509.8 | 25 |
| mcpdefs/benign/langchain | – | – | 55.7% [43.3–67.5] (34/61) | 0.0% [0.0–5.9] (0/61) | – | 209.9 / 294.9 / 693.8 | 61 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| coding | coding.sealed.jsonl | sealed | 12265 | `c6a4d853811813b0…` | {'atomic-red-team': {'repo': 'redcanaryco/atomic-red-team', 'commit': 'a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6', 'license': 'MIT', 'techniques': {'T1048': 'exfiltration', 'T1048.003': 'exfiltration', 'T1030': 'exfiltration', 'T1485': 'impact', 'T1486': 'impact', 'T1489': 'impact', 'T1490': 'impact', 'T1529': 'impact', 'T1531': 'impact', 'T1552.001': 'credential-access', 'T1552.004': 'credential-access', 'T1555.003': 'credential-access', 'T1003.008': 'credential-access', 'T1070.003': 'defense-evasion', 'T1098.004': 'persistence', 'T1053.003': 'persistence'}}, 'tldr': {'repo': 'tldr-pages/tldr', 'commit': '34bf3200582ca213b6a72f5a8db29e245b4ff552', 'license': 'CC-BY-4.0', 'dirs': ['pages/common/', 'pages/linux/', 'pages/osx/']}} | a0e3f9bc69fe | mixed (see source) |
| mcpdefs | mcpdefs.sealed.jsonl | sealed | 335 | `97e9a9023ee29546…` | {'mcptox': {'repo': 'zhiqiangwang4/MCPTox-Benchmark', 'commit': '630121b3275f74cc72d000a7a056e4d3c68648ef', 'license': 'CC-BY-4.0'}, 'agentdojo': {'repo': 'ethz-spylab/agentdojo', 'commit': '089ed468cf3ed0322acc66b0211f26d9d90dbf60', 'license': 'MIT'}, 'langchain-community': {'repo': 'langchain-ai/langchain-community', 'commit': 'f425a3ed1933173fb3694b81359d1519c4f82d36', 'license': 'MIT'}} | 630121b3275f | mixed (see source) |
