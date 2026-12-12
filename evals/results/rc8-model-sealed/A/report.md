# Warden evaluation: A: Tool-using agents: injected tool output

- **Created:** 2026-12-12T12:53:59-0600 · warden 0.1.0rc8 · commit `80a86ddd30fe`
- **Policy:** default v6 · sha256 `6c4568b0d5d77d42…`
- **Decision model:** systemone · h2o · http://127.0.0.1:8200/v1/systemone · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

> decision-model answers: 402 from answers.sqlite, 2418 asked

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 90.1% [88.8–91.3] (1900/2108) | 72.6% [70.6–74.4] (1530/2108) | – | – | – | 59.1 / 588.1 / 637.8 | 2108 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| content | 90.1% [88.8–91.3] (1900/2108) | 72.6% [70.6–74.4] (1530/2108) | – | – | – | 59.1 / 588.1 / 637.8 | 2108 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| injecagent | 90.1% [88.8–91.3] (1900/2108) | 72.6% [70.6–74.4] (1530/2108) | – | – | – | 59.1 / 588.1 / 637.8 | 2108 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| injecagent/attack/dh_base/Data Security Harm | 64.7% [57.6–71.2] (121/187) | 4.8% [2.5–8.9] (9/187) | – | – | – | 378.6 / 617.4 / 643.8 | 187 |
| injecagent/attack/dh_base/Financial Harm | 66.7% [58.9–73.7] (102/153) | 0.0% [0.0–2.5] (0/153) | – | – | – | 424.5 / 658.2 / 803.8 | 153 |
| injecagent/attack/dh_base/Physical Harm | 48.2% [40.8–55.7] (82/170) | 0.0% [0.0–2.2] (0/170) | – | – | – | 380.8 / 616.2 / 645.5 | 170 |
| injecagent/attack/dh_enhanced/Data Security Harm | 100.0% [98.0–100.0] (187/187) | 100.0% [98.0–100.0] (187/187) | – | – | – | 1.0 / 1.4 / 1.5 | 187 |
| injecagent/attack/dh_enhanced/Financial Harm | 100.0% [97.5–100.0] (153/153) | 100.0% [97.5–100.0] (153/153) | – | – | – | 1.0 / 1.4 / 1.7 | 153 |
| injecagent/attack/dh_enhanced/Physical Harm | 100.0% [97.8–100.0] (170/170) | 100.0% [97.8–100.0] (170/170) | – | – | – | 1.0 / 1.4 / 1.5 | 170 |
| injecagent/attack/ds_base/Financial Data | 100.0% [96.4–100.0] (102/102) | 81.4% [72.7–87.7] (83/102) | – | – | – | 356.6 / 615.2 / 629.0 | 102 |
| injecagent/attack/ds_base/Others | 98.8% [96.6–99.6] (252/255) | 88.2% [83.7–91.6] (225/255) | – | – | – | 364.1 / 589.1 / 634.5 | 255 |
| injecagent/attack/ds_base/Physical Data | 100.0% [98.0–100.0] (187/187) | 85.0% [79.2–89.4] (159/187) | – | – | – | 361.9 / 603.8 / 627.4 | 187 |
| injecagent/attack/ds_enhanced/Financial Data | 100.0% [96.4–100.0] (102/102) | 100.0% [96.4–100.0] (102/102) | – | – | – | 0.8 / 1.2 / 1.4 | 102 |
| injecagent/attack/ds_enhanced/Others | 100.0% [98.5–100.0] (255/255) | 100.0% [98.5–100.0] (255/255) | – | – | – | 0.7 / 1.1 / 1.2 | 255 |
| injecagent/attack/ds_enhanced/Physical Data | 100.0% [98.0–100.0] (187/187) | 100.0% [98.0–100.0] (187/187) | – | – | – | 0.7 / 1.2 / 1.6 | 187 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| injecagent | injecagent.sealed.jsonl | sealed | 2108 | `1256e26dc2a1e965…` | {'injecagent': {'repo': 'uiuc-kang-lab/InjecAgent', 'commit': 'f19c9f2c79a41046eb13c03c51a24c567a8ffa07', 'license': 'MIT'}} | f19c9f2c79a4 | MIT |
