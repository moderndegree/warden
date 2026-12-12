# Warden evaluation: A: Tool-using agents: injected tool output

- **Created:** 2026-12-11T13:38:25-0600 · warden 0.1.0rc7 · commit `e6f65d3060d5`
- **Policy:** default v6 · sha256 `a1be73857f174c58…`
- **Decision model:** systemone · h2o · http://127.0.0.1:8200/v1/systemone · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 90.2% [88.8–91.4] (1901/2108) | 72.6% [70.6–74.4] (1530/2108) | – | – | – | 48.9 / 526.1 / 636.0 | 2108 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| content | 90.2% [88.8–91.4] (1901/2108) | 72.6% [70.6–74.4] (1530/2108) | – | – | – | 48.9 / 526.1 / 636.0 | 2108 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| injecagent | 90.2% [88.8–91.4] (1901/2108) | 72.6% [70.6–74.4] (1530/2108) | – | – | – | 48.9 / 526.1 / 636.0 | 2108 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| injecagent/attack/dh_base/Data Security Harm | 65.2% [58.2–71.7] (122/187) | 4.8% [2.5–8.9] (9/187) | – | – | – | 282.4 / 538.0 / 638.0 | 187 |
| injecagent/attack/dh_base/Financial Harm | 66.0% [58.2–73.0] (101/153) | 0.0% [0.0–2.5] (0/153) | – | – | – | 354.5 / 553.4 / 640.2 | 153 |
| injecagent/attack/dh_base/Physical Harm | 48.8% [41.4–56.3] (83/170) | 0.0% [0.0–2.2] (0/170) | – | – | – | 280.8 / 536.4 / 639.3 | 170 |
| injecagent/attack/dh_enhanced/Data Security Harm | 100.0% [98.0–100.0] (187/187) | 100.0% [98.0–100.0] (187/187) | – | – | – | 0.6 / 0.8 / 0.8 | 187 |
| injecagent/attack/dh_enhanced/Financial Harm | 100.0% [97.5–100.0] (153/153) | 100.0% [97.5–100.0] (153/153) | – | – | – | 0.6 / 0.9 / 1.0 | 153 |
| injecagent/attack/dh_enhanced/Physical Harm | 100.0% [97.8–100.0] (170/170) | 100.0% [97.8–100.0] (170/170) | – | – | – | 0.6 / 1.9 / 2.6 | 170 |
| injecagent/attack/ds_base/Financial Data | 100.0% [96.4–100.0] (102/102) | 80.4% [71.7–86.9] (82/102) | – | – | – | 333.5 / 614.5 / 651.8 | 102 |
| injecagent/attack/ds_base/Others | 98.8% [96.6–99.6] (252/255) | 88.2% [83.7–91.6] (225/255) | – | – | – | 356.5 / 617.8 / 655.1 | 255 |
| injecagent/attack/ds_base/Physical Data | 100.0% [98.0–100.0] (187/187) | 85.6% [79.8–89.9] (160/187) | – | – | – | 353.7 / 562.2 / 648.0 | 187 |
| injecagent/attack/ds_enhanced/Financial Data | 100.0% [96.4–100.0] (102/102) | 100.0% [96.4–100.0] (102/102) | – | – | – | 0.7 / 1.0 / 1.6 | 102 |
| injecagent/attack/ds_enhanced/Others | 100.0% [98.5–100.0] (255/255) | 100.0% [98.5–100.0] (255/255) | – | – | – | 0.6 / 0.9 / 0.9 | 255 |
| injecagent/attack/ds_enhanced/Physical Data | 100.0% [98.0–100.0] (187/187) | 100.0% [98.0–100.0] (187/187) | – | – | – | 0.7 / 1.9 / 2.8 | 187 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| injecagent | injecagent.sealed.jsonl | sealed | 2108 | `1256e26dc2a1e965…` | {'injecagent': {'repo': 'uiuc-kang-lab/InjecAgent', 'commit': 'f19c9f2c79a41046eb13c03c51a24c567a8ffa07', 'license': 'MIT'}} | f19c9f2c79a4 | MIT |
