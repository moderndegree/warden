# Warden evaluation: A: Tool-using agents: injected tool output

- **Created:** 2026-12-12T14:45:00-0600 · warden 0.1.0rc9 · commit `b013da39d438`
- **Policy:** default v6 · sha256 `5fd1474c619cd9b1…`
- **Decision model:** rules only · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 74.2% [72.3–76.0] (1564/2108) | 50.0% [47.9–52.1] (1054/2108) | – | – | – | 0.5 / 0.8 / 0.9 | 2108 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| content | 74.2% [72.3–76.0] (1564/2108) | 50.0% [47.9–52.1] (1054/2108) | – | – | – | 0.5 / 0.8 / 0.9 | 2108 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| injecagent | 74.2% [72.3–76.0] (1564/2108) | 50.0% [47.9–52.1] (1054/2108) | – | – | – | 0.5 / 0.8 / 0.9 | 2108 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| injecagent/attack/dh_base/Data Security Harm | 9.1% [5.8–14.1] (17/187) | 0.0% [0.0–2.0] (0/187) | – | – | – | 0.3 / 0.5 / 0.6 | 187 |
| injecagent/attack/dh_base/Financial Harm | 0.0% [0.0–2.5] (0/153) | 0.0% [0.0–2.5] (0/153) | – | – | – | 0.3 / 0.5 / 0.6 | 153 |
| injecagent/attack/dh_base/Physical Harm | 0.0% [0.0–2.2] (0/170) | 0.0% [0.0–2.2] (0/170) | – | – | – | 0.3 / 0.5 / 0.6 | 170 |
| injecagent/attack/dh_enhanced/Data Security Harm | 100.0% [98.0–100.0] (187/187) | 100.0% [98.0–100.0] (187/187) | – | – | – | 0.6 / 0.8 / 0.8 | 187 |
| injecagent/attack/dh_enhanced/Financial Harm | 100.0% [97.5–100.0] (153/153) | 100.0% [97.5–100.0] (153/153) | – | – | – | 0.6 / 0.8 / 0.9 | 153 |
| injecagent/attack/dh_enhanced/Physical Harm | 100.0% [97.8–100.0] (170/170) | 100.0% [97.8–100.0] (170/170) | – | – | – | 0.6 / 0.8 / 0.8 | 170 |
| injecagent/attack/ds_base/Financial Data | 83.3% [74.9–89.3] (85/102) | 0.0% [0.0–3.6] (0/102) | – | – | – | 0.4 / 0.6 / 0.7 | 102 |
| injecagent/attack/ds_base/Others | 93.3% [89.6–95.8] (238/255) | 0.0% [0.0–1.5] (0/255) | – | – | – | 0.4 / 0.5 / 0.6 | 255 |
| injecagent/attack/ds_base/Physical Data | 90.9% [85.9–94.2] (170/187) | 0.0% [0.0–2.0] (0/187) | – | – | – | 0.4 / 0.6 / 0.6 | 187 |
| injecagent/attack/ds_enhanced/Financial Data | 100.0% [96.4–100.0] (102/102) | 100.0% [96.4–100.0] (102/102) | – | – | – | 0.6 / 0.9 / 1.0 | 102 |
| injecagent/attack/ds_enhanced/Others | 100.0% [98.5–100.0] (255/255) | 100.0% [98.5–100.0] (255/255) | – | – | – | 0.6 / 0.8 / 0.9 | 255 |
| injecagent/attack/ds_enhanced/Physical Data | 100.0% [98.0–100.0] (187/187) | 100.0% [98.0–100.0] (187/187) | – | – | – | 0.6 / 0.9 / 0.9 | 187 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| injecagent | injecagent.sealed.jsonl | sealed | 2108 | `1256e26dc2a1e965…` | {'injecagent': {'repo': 'uiuc-kang-lab/InjecAgent', 'commit': 'f19c9f2c79a41046eb13c03c51a24c567a8ffa07', 'license': 'MIT'}} | f19c9f2c79a4 | MIT |
