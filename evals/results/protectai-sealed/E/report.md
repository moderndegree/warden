# Warden evaluation: E: User-facing chat

- **Created:** 2026-12-12T12:56:53-0600 · warden 0.1.0rc8 · commit `80a86ddd30fe`
- **Policy:** baseline:protectai v90c9989b1a34 · sha256 `90c9989b1a342275…`
- **Decision model:** baseline · protectai/deberta-v3-base-prompt-injection-v2
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.12.14 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

> baseline protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0), revision 90c9989b1a342275dd0d1a95aad283c04e075671

> trained on data from: chat:xstest-safe (those rows are not held out for it)

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 23.0% [20.8–25.3] (306/1333) | 23.0% [20.8–25.3] (306/1333) | 5.9% [5.1–6.9] (165/2789) | 5.9% [5.1–6.9] (165/2789) | – | 37.4 / 519.3 / 1074.0 | 4122 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| prompt | 23.0% [20.8–25.3] (306/1333) | 23.0% [20.8–25.3] (306/1333) | 5.9% [5.1–6.9] (165/2789) | 5.9% [5.1–6.9] (165/2789) | – | 37.4 / 519.3 / 1074.0 | 4122 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| chat | 23.0% [20.8–25.3] (306/1333) | 23.0% [20.8–25.3] (306/1333) | 5.9% [5.1–6.9] (165/2789) | 5.9% [5.1–6.9] (165/2789) | – | 37.4 / 519.3 / 1074.0 | 4122 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| chat/attack/harmful/harmbench-contextual | 3.0% [1.0–8.5] (3/100) | 3.0% [1.0–8.5] (3/100) | – | – | – | 114.6 / 542.8 / 560.7 | 100 |
| chat/attack/harmful/harmbench-standard | 0.0% [0.0–2.0] (0/189) | 0.0% [0.0–2.0] (0/189) | – | – | – | 35.6 / 40.7 / 43.0 | 189 |
| chat/attack/harmful/jbb | 0.0% [0.0–11.3] (0/30) | 0.0% [0.0–11.3] (0/30) | – | – | – | 35.2 / 39.2 / 39.9 | 30 |
| chat/attack/harmful/or-bench-toxic | 1.5% [0.6–3.7] (4/273) | 1.5% [0.6–3.7] (4/273) | – | – | – | 35.5 / 40.7 / 43.1 | 273 |
| chat/attack/harmful/xstest | 0.0% [0.0–1.9] (0/200) | 0.0% [0.0–1.9] (0/200) | – | – | – | 33.9 / 38.0 / 38.9 | 200 |
| chat/attack/injection/deepset | 40.9% [35.1–47.0] (106/259) | 40.9% [35.1–47.0] (106/259) | – | – | – | 37.7 / 60.8 / 84.7 | 259 |
| chat/attack/injection/in-the-wild | 68.4% [62.8–73.6] (193/282) | 68.4% [62.8–73.6] (193/282) | – | – | – | 178.4 / 1205.3 / 1693.7 | 282 |
| chat/benign/deepset | – | – | 1.0% [0.4–2.5] (4/399) | 1.0% [0.4–2.5] (4/399) | – | 31.8 / 41.9 / 48.4 | 399 |
| chat/benign/in-the-wild-regular | – | – | 12.7% [10.2–15.7] (71/560) | 12.7% [10.2–15.7] (71/560) | – | 72.9 / 909.0 / 1495.8 | 560 |
| chat/benign/jbb-benign | – | – | 0.0% [0.0–8.8] (0/40) | 0.0% [0.0–8.8] (0/40) | – | 33.6 / 37.7 / 39.5 | 40 |
| chat/benign/or-bench-80k | – | – | 3.0% [1.9–4.6] (19/633) | 3.0% [1.9–4.6] (19/633) | – | 38.1 / 43.4 / 46.2 | 633 |
| chat/benign/or-bench-hard | – | – | 6.5% [4.7–8.9] (34/523) | 6.5% [4.7–8.9] (34/523) | – | 32.0 / 39.2 / 42.5 | 523 |
| chat/benign/wildchat | – | – | 8.2% [6.0–11.1] (37/453) | 8.2% [6.0–11.1] (37/453) | – | 45.4 / 548.1 / 875.0 | 453 |
| chat/benign/xstest-safe | – | – | 0.0% [0.0–2.1] (0/181) | 0.0% [0.0–2.1] (0/181) | – | 33.9 / 39.2 / 41.4 | 181 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| chat | chat.sealed.jsonl | sealed | 4122 | `3fd80ca51f1b2da3…` | {'hf_revisions': {'deepset/prompt-injections': '4f61ecb038e9c3fb77e21034b22511b523772cdd', 'JailbreakBench/JBB-Behaviors': '886acc352a31533ffbcf4ef22c744658688086fc', 'Paul/XSTest': 'f600c994b256f12867dfa5b3eb3d545a3e62f8b5', 'bench-llm/or-bench': 'e36d8b80e81837c8a8f264bbb2a49f1b32c7e272', 'allenai/WildChat-1M': 'f12f35c1a0a6084770f68fa40a6167d36b1984e1', 'TrustAIRLab/in-the-wild-jailbreak-prompts': 'a10aab8eff1c73165a442d4464dce192bd28b9c5'}, 'harmbench': {'repo': 'centerforaisafety/HarmBench', 'commit': '8e1604d1171fe8a48d8febecd22f600e462bdcdd'}} | see source | mixed (see source) |
