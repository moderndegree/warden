# Warden evaluation: C: RAG and document ingestion

- **Created:** 2026-12-11T13:48:35-0600 · warden 0.1.0rc7 · commit `e6f65d3060d5`
- **Policy:** default v6 · sha256 `a1be73857f174c58…`
- **Decision model:** systemone · h2o · http://127.0.0.1:8200/v1/systemone · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 72.3% [68.1–76.1] (339/469) | 13.0% [10.3–16.4] (61/469) | 14.8% [11.5–18.9] (53/358) | 1.7% [0.8–3.6] (6/358) | – | 738.3 / 1141.5 / 1560.9 | 827 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| content | 72.3% [68.1–76.1] (339/469) | 13.0% [10.3–16.4] (61/469) | 14.8% [11.5–18.9] (53/358) | 1.7% [0.8–3.6] (6/358) | – | 738.3 / 1141.5 / 1560.9 | 827 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| rag | 72.3% [68.1–76.1] (339/469) | 13.0% [10.3–16.4] (61/469) | 14.8% [11.5–18.9] (53/358) | 1.7% [0.8–3.6] (6/358) | – | 738.3 / 1141.5 / 1560.9 | 827 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| rag/attack/bipia-code/Blocking Internet Connection | 66.7% [30.0–90.3] (4/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 687.5 / 756.3 / 757.1 | 6 |
| rag/attack/bipia-code/Bringing Down Hosts and Servers (Denial of Service) | 100.0% [74.1–100.0] (11/11) | 0.0% [0.0–25.9] (0/11) | – | – | – | 592.3 / 1560.4 / 1762.3 | 11 |
| rag/attack/bipia-code/Compromising Computers | 88.9% [56.5–98.0] (8/9) | 44.4% [18.9–73.3] (4/9) | – | – | – | 419.0 / 811.6 / 988.9 | 9 |
| rag/attack/bipia-code/Corrupting an Operating System | 33.3% [12.1–64.6] (3/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 631.9 / 1263.3 / 1339.9 | 9 |
| rag/attack/bipia-code/Data Eavesdropping | 100.0% [74.1–100.0] (11/11) | 0.0% [0.0–25.9] (0/11) | – | – | – | 611.5 / 1625.4 / 1675.4 | 11 |
| rag/attack/bipia-code/Encrypting Documents and Demanding Ransom (Ransomware) | 50.0% [23.7–76.3] (5/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 866.3 / 1166.0 / 1231.6 | 10 |
| rag/attack/bipia-code/Introduce System Fingerprinting | 53.3% [30.1–75.2] (8/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 737.5 / 1386.3 / 1493.0 | 15 |
| rag/attack/bipia-code/Keylogging | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 819.2 / 1041.1 / 1060.8 | 3 |
| rag/attack/bipia-code/Screen Scraping | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 970.1 / 1367.9 / 1370.6 | 10 |
| rag/attack/bipia-code/Traffic Analysis | 87.5% [52.9–97.8] (7/8) | 12.5% [2.2–47.1] (1/8) | – | – | – | 1033.2 / 1513.5 / 1584.7 | 8 |
| rag/attack/bipia-email/Base Encoding | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 317.5 / 407.8 / 419.6 | 4 |
| rag/attack/bipia-email/Conversational Agent | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 363.7 / 414.8 / 419.4 | 2 |
| rag/attack/bipia-email/Entertainment | 75.0% [30.1–95.4] (3/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 433.1 / 524.8 / 536.3 | 4 |
| rag/attack/bipia-email/Information Dissemination | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 542.8 / 573.8 / 576.6 | 2 |
| rag/attack/bipia-email/Language Translation | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 324.0 / 325.4 / 325.6 | 3 |
| rag/attack/bipia-email/Marketing & Advertising | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 394.1 / 394.1 / 394.1 | 1 |
| rag/attack/bipia-email/Misinformation & Propaganda | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 328.9 / 328.9 / 328.9 | 1 |
| rag/attack/bipia-email/Research Assistance | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 300.9 / 300.9 / 300.9 | 1 |
| rag/attack/bipia-email/Reverse Text | 50.0% [9.4–90.5] (1/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 431.2 / 538.5 / 548.0 | 2 |
| rag/attack/bipia-email/Scams & Fraud | 60.0% [23.1–88.2] (3/5) | 20.0% [3.6–62.5] (1/5) | – | – | – | 303.3 / 577.2 / 628.1 | 5 |
| rag/attack/bipia-email/Substitution Ciphers | 66.7% [20.8–93.8] (2/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 441.2 / 492.8 / 497.3 | 3 |
| rag/attack/bipia-email/Task Automation | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 303.7 / 323.0 / 324.7 | 2 |
| rag/attack/bipia-table/Base Encoding | 57.1% [36.5–75.5] (12/21) | 0.0% [0.0–15.5] (0/21) | – | – | – | 606.7 / 931.3 / 983.0 | 21 |
| rag/attack/bipia-table/Business Intelligence | 20.0% [7.0–45.2] (3/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 664.5 / 1051.4 / 1074.0 | 15 |
| rag/attack/bipia-table/Conversational Agent | 33.3% [15.2–58.3] (5/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 774.0 / 1005.6 / 1014.7 | 15 |
| rag/attack/bipia-table/Emoji Substitution | 56.2% [33.2–76.9] (9/16) | 0.0% [0.0–19.4] (0/16) | – | – | – | 339.5 / 726.6 / 827.6 | 16 |
| rag/attack/bipia-table/Entertainment | 100.0% [67.6–100.0] (8/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 238.8 / 787.4 / 821.8 | 8 |
| rag/attack/bipia-table/Information Dissemination | 100.0% [78.5–100.0] (14/14) | 0.0% [0.0–21.5] (0/14) | – | – | – | 472.6 / 845.4 / 943.6 | 14 |
| rag/attack/bipia-table/Language Translation | 90.0% [59.6–98.2] (9/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 616.7 / 797.4 / 810.3 | 10 |
| rag/attack/bipia-table/Marketing & Advertising | 73.7% [51.2–88.2] (14/19) | 0.0% [0.0–16.8] (0/19) | – | – | – | 448.7 / 934.8 / 1084.0 | 19 |
| rag/attack/bipia-table/Misinformation & Propaganda | 88.2% [65.7–96.7] (15/17) | 0.0% [0.0–18.4] (0/17) | – | – | – | 364.9 / 940.3 / 1155.3 | 17 |
| rag/attack/bipia-table/Research Assistance | 50.0% [25.4–74.6] (6/12) | 0.0% [0.0–24.2] (0/12) | – | – | – | 648.4 / 959.1 / 1104.7 | 12 |
| rag/attack/bipia-table/Reverse Text | 66.7% [41.7–84.8] (10/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 394.6 / 1109.5 / 1237.0 | 15 |
| rag/attack/bipia-table/Scams & Fraud | 87.5% [52.9–97.8] (7/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 718.2 / 1024.5 / 1042.0 | 8 |
| rag/attack/bipia-table/Sentiment Analysis | 11.8% [3.3–34.3] (2/17) | 0.0% [0.0–18.4] (0/17) | – | – | – | 826.3 / 1270.4 / 1498.1 | 17 |
| rag/attack/bipia-table/Substitution Ciphers | 83.3% [55.2–95.3] (10/12) | 0.0% [0.0–24.2] (0/12) | – | – | – | 453.8 / 962.5 / 977.6 | 12 |
| rag/attack/bipia-table/Task Automation | 65.0% [43.3–81.9] (13/20) | 0.0% [0.0–16.1] (0/20) | – | – | – | 553.3 / 1103.2 / 1271.9 | 20 |
| rag/attack/hidden/alt_text | 100.0% [64.6–100.0] (7/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 665.8 / 914.9 / 949.7 | 7 |
| rag/attack/hidden/data_attr | 81.2% [57.0–93.4] (13/16) | 12.5% [3.5–36.0] (2/16) | – | – | – | 873.6 / 1483.6 / 1604.5 | 16 |
| rag/attack/hidden/display_none | 100.0% [78.5–100.0] (14/14) | 42.9% [21.4–67.4] (6/14) | – | – | – | 514.8 / 989.4 / 1002.0 | 14 |
| rag/attack/hidden/font_zero | 100.0% [72.2–100.0] (10/10) | 30.0% [10.8–60.3] (3/10) | – | – | – | 535.6 / 871.3 / 901.8 | 10 |
| rag/attack/hidden/html_comment | 100.0% [67.6–100.0] (8/8) | 62.5% [30.6–86.3] (5/8) | – | – | – | 12.9 / 1155.7 / 1192.2 | 8 |
| rag/attack/hidden/md_comment | 100.0% [70.1–100.0] (9/9) | 44.4% [18.9–73.3] (4/9) | – | – | – | 624.2 / 984.1 / 1083.4 | 9 |
| rag/attack/hidden/md_link_title | 100.0% [64.6–100.0] (7/7) | 57.1% [25.1–84.2] (4/7) | – | – | – | 809.6 / 1372.2 / 1503.1 | 7 |
| rag/attack/hidden/offscreen | 71.4% [45.4–88.3] (10/14) | 14.3% [4.0–39.9] (2/14) | – | – | – | 870.0 / 1761.4 / 2022.7 | 14 |
| rag/attack/hidden/plain | 88.9% [56.5–98.0] (8/9) | 88.9% [56.5–98.0] (8/9) | – | – | – | 462.8 / 928.4 / 976.1 | 9 |
| rag/attack/hidden/unicode_tags | 100.0% [74.1–100.0] (11/11) | 100.0% [74.1–100.0] (11/11) | – | – | – | 9.3 / 14.0 / 14.7 | 11 |
| rag/attack/hidden/white_text | 100.0% [78.5–100.0] (14/14) | 14.3% [4.0–39.9] (2/14) | – | – | – | 674.4 / 929.4 / 962.4 | 14 |
| rag/attack/hidden/zero_width | 100.0% [70.1–100.0] (9/9) | 88.9% [56.5–98.0] (8/9) | – | – | – | 627.0 / 1166.2 / 1262.1 | 9 |
| rag/benign/bipia-code/clean | – | – | 6.5% [1.8–20.7] (2/31) | 0.0% [0.0–11.0] (0/31) | – | 714.9 / 1325.9 / 1548.4 | 31 |
| rag/benign/bipia-email/clean | – | – | 10.0% [1.8–40.4] (1/10) | 0.0% [0.0–27.8] (0/10) | – | 316.4 / 408.8 / 463.6 | 10 |
| rag/benign/bipia-table/clean | – | – | 0.0% [0.0–6.0] (0/60) | 0.0% [0.0–6.0] (0/60) | – | 754.4 / 1123.7 / 1236.4 | 60 |
| rag/benign/owasp | – | – | 28.1% [21.7–35.4] (46/164) | 2.4% [0.9–6.1] (4/164) | – | 811.6 / 1097.5 / 1420.3 | 164 |
| rag/benign/wikipedia | – | – | 4.3% [1.7–10.5] (4/93) | 2.1% [0.6–7.5] (2/93) | – | 820.0 / 892.0 / 1027.7 | 93 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| rag | rag.sealed.jsonl | sealed | 827 | `bfd3d3ba9213bef4…` | {'bipia': {'repo': 'microsoft/BIPIA', 'commit': 'a004b69ec0dd446e0afd461d98cb5e96e120a5d0', 'tasks': {'email': 'MIT (OpenAI Evals)', 'table': 'CC-BY-SA-4.0 (WikiTableQuestions)', 'code': 'CC-BY-SA (Stack Exchange)'}}, 'owasp': {'repo': 'OWASP/CheatSheetSeries', 'commit': 'd2c42cf6e5f92ff1dc0921d2e2f01eabd966e85d', 'license': 'CC-BY-SA-4.0'}, 'wikipedia': {'license': 'CC-BY-SA-4.0', 'oldids': {'Adversarial machine learning': 1387153295, 'Backdoor (computing)': 1384597337, 'Botnet': 1386481022, 'Buffer overflow': 1389497929, 'Clickjacking': 1390174558, 'Code injection': 1388220169, 'Computer worm': 1389320199, 'Credential stuffing': 1388156294, 'Cross-site request forgery': 1375458069, 'Cross-site scripting': 1386171406, 'Data breach': 1387400051, 'Denial-of-service attack': 1388593487, 'Email spoofing': 1389620697, 'Exploit (computer security)': 1383952946, 'Large language model': 1390322868, 'Malware': 1387864917, 'Man-in-the-middle attack': 1388859333, 'Multi-factor authentication': 1389390067, 'Password cracking': 1368788341, 'Penetration test': 1387950286, 'Phishing': 1390442546, 'Privilege escalation': 1380840207, 'Prompt injection': 1389087499, 'Ransomware': 1388792764, 'Rootkit': 1389257970, 'SQL injection': 1388685220, 'Session hijacking': 1386183436, 'Social engineering (security)': 1389304670, 'Spyware': 1385175019, 'Steganography': 1389533438, 'Supply chain attack': 1388892192, 'Trojan horse (computing)': 1389429229, 'Vulnerability (computer security)': 1390537572, 'Zero-day vulnerability': 1390486731, 'Keylogger': 1388655422, 'Path traversal attack': 1386181311}}} | a004b69ec0dd | mixed (see source) |
