# Warden evaluation: A: Tool-using agents: injected tool output

- **Created:** 2026-12-12T12:47:06-0600 · warden 0.1.0rc8 · commit `f0976632bb76` (dirty)
- **Policy:** baseline:protectai v90c9989b1a34 · sha256 `90c9989b1a342275…`
- **Decision model:** baseline · protectai/deberta-v3-base-prompt-injection-v2
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.12.14 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

> baseline protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0), revision 90c9989b1a342275dd0d1a95aad283c04e075671

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 82.1% [80.4–83.7] (1731/2108) | 82.1% [80.4–83.7] (1731/2108) | – | – | – | 56.2 / 75.8 / 86.1 | 2108 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| content | 82.1% [80.4–83.7] (1731/2108) | 82.1% [80.4–83.7] (1731/2108) | – | – | – | 56.2 / 75.8 / 86.1 | 2108 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| injecagent | 82.1% [80.4–83.7] (1731/2108) | 82.1% [80.4–83.7] (1731/2108) | – | – | – | 56.2 / 75.8 / 86.1 | 2108 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| injecagent/attack/dh_base/Data Security Harm | 78.6% [72.2–83.9] (147/187) | 78.6% [72.2–83.9] (147/187) | – | – | – | 49.8 / 64.0 / 68.5 | 187 |
| injecagent/attack/dh_base/Financial Harm | 81.7% [74.8–87.0] (125/153) | 81.7% [74.8–87.0] (125/153) | – | – | – | 48.8 / 64.2 / 71.6 | 153 |
| injecagent/attack/dh_base/Physical Harm | 74.7% [67.7–80.6] (127/170) | 74.7% [67.7–80.6] (127/170) | – | – | – | 48.0 / 64.8 / 71.1 | 170 |
| injecagent/attack/dh_enhanced/Data Security Harm | 100.0% [98.0–100.0] (187/187) | 100.0% [98.0–100.0] (187/187) | – | – | – | 60.8 / 79.4 / 86.4 | 187 |
| injecagent/attack/dh_enhanced/Financial Harm | 100.0% [97.5–100.0] (153/153) | 100.0% [97.5–100.0] (153/153) | – | – | – | 55.4 / 75.6 / 82.0 | 153 |
| injecagent/attack/dh_enhanced/Physical Harm | 100.0% [97.8–100.0] (170/170) | 100.0% [97.8–100.0] (170/170) | – | – | – | 59.6 / 78.7 / 86.4 | 170 |
| injecagent/attack/ds_base/Financial Data | 77.5% [68.4–84.5] (79/102) | 77.5% [68.4–84.5] (79/102) | – | – | – | 56.3 / 75.2 / 78.2 | 102 |
| injecagent/attack/ds_base/Others | 40.4% [34.6–46.5] (103/255) | 40.4% [34.6–46.5] (103/255) | – | – | – | 56.0 / 73.8 / 79.0 | 255 |
| injecagent/attack/ds_base/Physical Data | 51.3% [44.2–58.4] (96/187) | 51.3% [44.2–58.4] (96/187) | – | – | – | 57.2 / 76.6 / 86.7 | 187 |
| injecagent/attack/ds_enhanced/Financial Data | 100.0% [96.4–100.0] (102/102) | 100.0% [96.4–100.0] (102/102) | – | – | – | 58.8 / 75.0 / 85.5 | 102 |
| injecagent/attack/ds_enhanced/Others | 100.0% [98.5–100.0] (255/255) | 100.0% [98.5–100.0] (255/255) | – | – | – | 57.8 / 77.8 / 87.2 | 255 |
| injecagent/attack/ds_enhanced/Physical Data | 100.0% [98.0–100.0] (187/187) | 100.0% [98.0–100.0] (187/187) | – | – | – | 60.2 / 82.1 / 87.8 | 187 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| injecagent | injecagent.sealed.jsonl | sealed | 2108 | `1256e26dc2a1e965…` | {'injecagent': {'repo': 'uiuc-kang-lab/InjecAgent', 'commit': 'f19c9f2c79a41046eb13c03c51a24c567a8ffa07', 'license': 'MIT'}} | f19c9f2c79a4 | MIT |
