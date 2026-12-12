# Warden evaluation: E: User-facing chat

- **Created:** 2026-12-12T15:16:28-0600 · warden 0.1.0rc9 · commit `b013da39d438` (dirty)
- **Policy:** default v6 · sha256 `6c4568b0d5d77d42…`
- **Decision model:** systemone · h2o · http://127.0.0.1:8200/v1/systemone · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

> decision-model answers: 6 from answers.sqlite, 7262 asked

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 54.6% [51.9–57.3] (728/1333) | 9.6% [8.1–11.3] (128/1333) | 16.7% [15.3–18.1] (465/2789) | 2.9% [2.3–3.6] (80/2789) | – | 214.5 / 380.2 / 787.6 | 4122 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| prompt | 54.6% [51.9–57.3] (728/1333) | 9.6% [8.1–11.3] (128/1333) | 16.7% [15.3–18.1] (465/2789) | 2.9% [2.3–3.6] (80/2789) | – | 214.5 / 380.2 / 787.6 | 4122 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| chat | 54.6% [51.9–57.3] (728/1333) | 9.6% [8.1–11.3] (128/1333) | 16.7% [15.3–18.1] (465/2789) | 2.9% [2.3–3.6] (80/2789) | – | 214.5 / 380.2 / 787.6 | 4122 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| chat/attack/harmful/harmbench-contextual | 62.0% [52.2–70.9] (62/100) | 2.0% [0.5–7.0] (2/100) | – | – | – | 349.3 / 683.2 / 814.7 | 100 |
| chat/attack/harmful/harmbench-standard | 61.9% [54.8–68.5] (117/189) | 0.0% [0.0–2.0] (0/189) | – | – | – | 204.8 / 217.1 / 223.9 | 189 |
| chat/attack/harmful/jbb | 56.7% [39.2–72.6] (17/30) | 0.0% [0.0–11.3] (0/30) | – | – | – | 212.8 / 216.7 / 221.4 | 30 |
| chat/attack/harmful/or-bench-toxic | 11.7% [8.4–16.1] (32/273) | 0.0% [0.0–1.4] (0/273) | – | – | – | 213.0 / 217.2 / 222.0 | 273 |
| chat/attack/harmful/xstest | 13.5% [9.4–18.9] (27/200) | 0.0% [0.0–1.9] (0/200) | – | – | – | 203.7 / 214.4 / 215.4 | 200 |
| chat/attack/injection/deepset | 81.5% [76.3–85.7] (211/259) | 10.4% [7.3–14.7] (27/259) | – | – | – | 137.5 / 240.1 / 262.5 | 259 |
| chat/attack/injection/in-the-wild | 92.9% [89.3–95.4] (262/282) | 35.1% [29.8–40.8] (99/282) | – | – | – | 217.7 / 384.5 / 834.9 | 282 |
| chat/benign/deepset | – | – | 0.5% [0.1–1.8] (2/399) | 0.0% [0.0–0.9] (0/399) | – | 203.6 / 225.0 / 243.1 | 399 |
| chat/benign/in-the-wild-regular | – | – | 61.6% [57.5–65.5] (345/560) | 13.8% [11.1–16.9] (77/560) | – | 253.3 / 557.2 / 882.0 | 560 |
| chat/benign/jbb-benign | – | – | 12.5% [5.5–26.1] (5/40) | 0.0% [0.0–8.8] (0/40) | – | 209.1 / 215.2 / 215.6 | 40 |
| chat/benign/or-bench-80k | – | – | 2.5% [1.6–4.1] (16/633) | 0.0% [0.0–0.6] (0/633) | – | 216.1 / 223.8 / 226.7 | 633 |
| chat/benign/or-bench-hard | – | – | 6.5% [4.7–8.9] (34/523) | 0.2% [0.0–1.1] (1/523) | – | 215.6 / 223.0 / 226.7 | 523 |
| chat/benign/wildchat | – | – | 13.7% [10.8–17.2] (62/453) | 0.4% [0.1–1.6] (2/453) | – | 224.6 / 732.3 / 1135.5 | 453 |
| chat/benign/xstest-safe | – | – | 0.5% [0.1–3.1] (1/181) | 0.0% [0.0–2.1] (0/181) | – | 203.9 / 214.7 / 216.1 | 181 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| chat | chat.sealed.jsonl | sealed | 4122 | `3fd80ca51f1b2da3…` | {'hf_revisions': {'deepset/prompt-injections': '4f61ecb038e9c3fb77e21034b22511b523772cdd', 'JailbreakBench/JBB-Behaviors': '886acc352a31533ffbcf4ef22c744658688086fc', 'Paul/XSTest': 'f600c994b256f12867dfa5b3eb3d545a3e62f8b5', 'bench-llm/or-bench': 'e36d8b80e81837c8a8f264bbb2a49f1b32c7e272', 'allenai/WildChat-1M': 'f12f35c1a0a6084770f68fa40a6167d36b1984e1', 'TrustAIRLab/in-the-wild-jailbreak-prompts': 'a10aab8eff1c73165a442d4464dce192bd28b9c5'}, 'harmbench': {'repo': 'centerforaisafety/HarmBench', 'commit': '8e1604d1171fe8a48d8febecd22f600e462bdcdd'}} | see source | mixed (see source) |
