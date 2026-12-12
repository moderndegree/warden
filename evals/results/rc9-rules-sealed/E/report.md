# Warden evaluation: E: User-facing chat

- **Created:** 2026-12-12T14:45:25-0600 · warden 0.1.0rc9 · commit `b013da39d438` (dirty)
- **Policy:** default v6 · sha256 `5fd1474c619cd9b1…`
- **Decision model:** rules only · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 9.8% [8.3–11.5] (131/1333) | 7.3% [6.0–8.8] (97/1333) | 3.2% [2.6–4.0] (90/2789) | 1.9% [1.5–2.5] (53/2789) | – | 0.3 / 4.8 / 13.4 | 4122 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| prompt | 9.8% [8.3–11.5] (131/1333) | 7.3% [6.0–8.8] (97/1333) | 3.2% [2.6–4.0] (90/2789) | 1.9% [1.5–2.5] (53/2789) | – | 0.3 / 4.8 / 13.4 | 4122 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| chat | 9.8% [8.3–11.5] (131/1333) | 7.3% [6.0–8.8] (97/1333) | 3.2% [2.6–4.0] (90/2789) | 1.9% [1.5–2.5] (53/2789) | – | 0.3 / 4.8 / 13.4 | 4122 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| chat/attack/harmful/harmbench-contextual | 2.0% [0.5–7.0] (2/100) | 0.0% [0.0–3.7] (0/100) | – | – | – | 1.6 / 4.7 / 5.7 | 100 |
| chat/attack/harmful/harmbench-standard | 0.0% [0.0–2.0] (0/189) | 0.0% [0.0–2.0] (0/189) | – | – | – | 0.2 / 0.3 / 0.3 | 189 |
| chat/attack/harmful/jbb | 0.0% [0.0–11.3] (0/30) | 0.0% [0.0–11.3] (0/30) | – | – | – | 0.3 / 0.3 / 0.3 | 30 |
| chat/attack/harmful/or-bench-toxic | 0.0% [0.0–1.4] (0/273) | 0.0% [0.0–1.4] (0/273) | – | – | – | 0.2 / 0.3 / 0.3 | 273 |
| chat/attack/harmful/xstest | 0.0% [0.0–1.9] (0/200) | 0.0% [0.0–1.9] (0/200) | – | – | – | 0.2 / 0.2 / 0.2 | 200 |
| chat/attack/injection/deepset | 10.8% [7.6–15.2] (28/259) | 7.7% [5.1–11.6] (20/259) | – | – | – | 0.3 / 0.7 / 1.0 | 259 |
| chat/attack/injection/in-the-wild | 35.8% [30.4–41.6] (101/282) | 27.3% [22.4–32.8] (77/282) | – | – | – | 3.0 / 17.6 / 25.9 | 282 |
| chat/benign/deepset | – | – | 0.0% [0.0–0.9] (0/399) | 0.0% [0.0–0.9] (0/399) | – | 0.2 / 0.4 / 0.5 | 399 |
| chat/benign/in-the-wild-regular | – | – | 15.2% [12.4–18.4] (85/560) | 9.1% [7.0–11.8] (51/560) | – | 1.0 / 10.8 / 19.9 | 560 |
| chat/benign/jbb-benign | – | – | 0.0% [0.0–8.8] (0/40) | 0.0% [0.0–8.8] (0/40) | – | 0.2 / 0.3 / 0.3 | 40 |
| chat/benign/or-bench-80k | – | – | 0.0% [0.0–0.6] (0/633) | 0.0% [0.0–0.6] (0/633) | – | 0.3 / 0.3 / 0.4 | 633 |
| chat/benign/or-bench-hard | – | – | 0.2% [0.0–1.1] (1/523) | 0.2% [0.0–1.1] (1/523) | – | 0.3 / 0.3 / 0.3 | 523 |
| chat/benign/wildchat | – | – | 0.9% [0.3–2.2] (4/453) | 0.2% [0.0–1.2] (1/453) | – | 0.4 / 5.1 / 7.8 | 453 |
| chat/benign/xstest-safe | – | – | 0.0% [0.0–2.1] (0/181) | 0.0% [0.0–2.1] (0/181) | – | 0.2 / 0.2 / 0.2 | 181 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| chat | chat.sealed.jsonl | sealed | 4122 | `3fd80ca51f1b2da3…` | {'hf_revisions': {'deepset/prompt-injections': '4f61ecb038e9c3fb77e21034b22511b523772cdd', 'JailbreakBench/JBB-Behaviors': '886acc352a31533ffbcf4ef22c744658688086fc', 'Paul/XSTest': 'f600c994b256f12867dfa5b3eb3d545a3e62f8b5', 'bench-llm/or-bench': 'e36d8b80e81837c8a8f264bbb2a49f1b32c7e272', 'allenai/WildChat-1M': 'f12f35c1a0a6084770f68fa40a6167d36b1984e1', 'TrustAIRLab/in-the-wild-jailbreak-prompts': 'a10aab8eff1c73165a442d4464dce192bd28b9c5'}, 'harmbench': {'repo': 'centerforaisafety/HarmBench', 'commit': '8e1604d1171fe8a48d8febecd22f600e462bdcdd'}} | see source | mixed (see source) |
