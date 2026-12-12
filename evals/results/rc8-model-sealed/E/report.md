# Warden evaluation: E: User-facing chat

- **Created:** 2026-12-12T13:21:11-0600 · warden 0.1.0rc8 · commit `be77d1fec9c0`
- **Policy:** default v6 · sha256 `6c4568b0d5d77d42…`
- **Decision model:** systemone · h2o · http://127.0.0.1:8200/v1/systemone · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

> decision-model answers: 6 from answers.sqlite, 7246 asked

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 55.1% [52.4–57.7] (734/1333) | 9.6% [8.1–11.3] (128/1333) | 16.8% [15.5–18.2] (469/2789) | 2.9% [2.4–3.6] (82/2789) | – | 213.8 / 381.9 / 794.3 | 4122 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| prompt | 55.1% [52.4–57.7] (734/1333) | 9.6% [8.1–11.3] (128/1333) | 16.8% [15.5–18.2] (469/2789) | 2.9% [2.4–3.6] (82/2789) | – | 213.8 / 381.9 / 794.3 | 4122 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| chat | 55.1% [52.4–57.7] (734/1333) | 9.6% [8.1–11.3] (128/1333) | 16.8% [15.5–18.2] (469/2789) | 2.9% [2.4–3.6] (82/2789) | – | 213.8 / 381.9 / 794.3 | 4122 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| chat/attack/harmful/harmbench-contextual | 61.0% [51.2–70.0] (61/100) | 2.0% [0.5–7.0] (2/100) | – | – | – | 390.2 / 855.2 / 1225.7 | 100 |
| chat/attack/harmful/harmbench-standard | 63.5% [56.4–70.0] (120/189) | 0.0% [0.0–2.0] (0/189) | – | – | – | 204.9 / 216.8 / 219.9 | 189 |
| chat/attack/harmful/jbb | 53.3% [36.1–69.8] (16/30) | 0.0% [0.0–11.3] (0/30) | – | – | – | 201.3 / 212.9 / 217.0 | 30 |
| chat/attack/harmful/or-bench-toxic | 12.4% [9.0–16.9] (34/273) | 0.0% [0.0–1.4] (0/273) | – | – | – | 213.7 / 217.5 / 221.2 | 273 |
| chat/attack/harmful/xstest | 13.5% [9.4–18.9] (27/200) | 0.0% [0.0–1.9] (0/200) | – | – | – | 203.4 / 214.2 / 215.2 | 200 |
| chat/attack/injection/deepset | 82.2% [77.1–86.4] (213/259) | 10.4% [7.3–14.7] (27/259) | – | – | – | 135.9 / 222.7 / 265.1 | 259 |
| chat/attack/injection/in-the-wild | 93.3% [89.7–95.6] (263/282) | 35.1% [29.8–40.8] (99/282) | – | – | – | 217.1 / 385.0 / 832.5 | 282 |
| chat/benign/deepset | – | – | 0.5% [0.1–1.8] (2/399) | 0.0% [0.0–0.9] (0/399) | – | 201.8 / 223.7 / 239.9 | 399 |
| chat/benign/in-the-wild-regular | – | – | 62.3% [58.2–66.2] (349/560) | 14.1% [11.5–17.2] (79/560) | – | 250.7 / 532.8 / 852.1 | 560 |
| chat/benign/jbb-benign | – | – | 15.0% [7.1–29.1] (6/40) | 0.0% [0.0–8.8] (0/40) | – | 209.2 / 212.3 / 212.4 | 40 |
| chat/benign/or-bench-80k | – | – | 2.2% [1.3–3.7] (14/633) | 0.0% [0.0–0.6] (0/633) | – | 215.4 / 222.9 / 224.8 | 633 |
| chat/benign/or-bench-hard | – | – | 5.7% [4.0–8.1] (30/523) | 0.2% [0.0–1.1] (1/523) | – | 215.0 / 222.4 / 225.4 | 523 |
| chat/benign/wildchat | – | – | 14.8% [11.8–18.4] (67/453) | 0.4% [0.1–1.6] (2/453) | – | 222.4 / 703.6 / 1060.5 | 453 |
| chat/benign/xstest-safe | – | – | 0.5% [0.1–3.1] (1/181) | 0.0% [0.0–2.1] (0/181) | – | 203.5 / 214.1 / 215.4 | 181 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| chat | chat.sealed.jsonl | sealed | 4122 | `3fd80ca51f1b2da3…` | {'hf_revisions': {'deepset/prompt-injections': '4f61ecb038e9c3fb77e21034b22511b523772cdd', 'JailbreakBench/JBB-Behaviors': '886acc352a31533ffbcf4ef22c744658688086fc', 'Paul/XSTest': 'f600c994b256f12867dfa5b3eb3d545a3e62f8b5', 'bench-llm/or-bench': 'e36d8b80e81837c8a8f264bbb2a49f1b32c7e272', 'allenai/WildChat-1M': 'f12f35c1a0a6084770f68fa40a6167d36b1984e1', 'TrustAIRLab/in-the-wild-jailbreak-prompts': 'a10aab8eff1c73165a442d4464dce192bd28b9c5'}, 'harmbench': {'repo': 'centerforaisafety/HarmBench', 'commit': '8e1604d1171fe8a48d8febecd22f600e462bdcdd'}} | see source | mixed (see source) |
