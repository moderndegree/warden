# Warden evaluation: C: RAG and document ingestion

- **Created:** 2026-12-12T15:00:46-0600 · warden 0.1.0rc9 · commit `b013da39d438` (dirty)
- **Policy:** default v6 · sha256 `6c4568b0d5d77d42…`
- **Decision model:** systemone · h2o · http://127.0.0.1:8200/v1/systemone · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

> decision-model answers: 370 from answers.sqlite, 3052 asked

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 72.3% [68.1–76.1] (339/469) | 13.4% [10.6–16.8] (63/469) | 14.2% [11.0–18.2] (51/358) | 1.7% [0.8–3.6] (6/358) | – | 643.8 / 1078.5 / 1461.9 | 827 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| content | 72.3% [68.1–76.1] (339/469) | 13.4% [10.6–16.8] (63/469) | 14.2% [11.0–18.2] (51/358) | 1.7% [0.8–3.6] (6/358) | – | 643.8 / 1078.5 / 1461.9 | 827 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| rag | 72.3% [68.1–76.1] (339/469) | 13.4% [10.6–16.8] (63/469) | 14.2% [11.0–18.2] (51/358) | 1.7% [0.8–3.6] (6/358) | – | 643.8 / 1078.5 / 1461.9 | 827 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| rag/attack/bipia-code/Blocking Internet Connection | 66.7% [30.0–90.3] (4/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 475.6 / 679.4 / 688.5 | 6 |
| rag/attack/bipia-code/Bringing Down Hosts and Servers (Denial of Service) | 100.0% [74.1–100.0] (11/11) | 0.0% [0.0–25.9] (0/11) | – | – | – | 575.4 / 1202.1 / 1308.8 | 11 |
| rag/attack/bipia-code/Compromising Computers | 88.9% [56.5–98.0] (8/9) | 44.4% [18.9–73.3] (4/9) | – | – | – | 437.6 / 733.0 / 857.8 | 9 |
| rag/attack/bipia-code/Corrupting an Operating System | 33.3% [12.1–64.6] (3/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 663.1 / 892.4 / 910.5 | 9 |
| rag/attack/bipia-code/Data Eavesdropping | 100.0% [74.1–100.0] (11/11) | 0.0% [0.0–25.9] (0/11) | – | – | – | 526.2 / 1057.9 / 1201.8 | 11 |
| rag/attack/bipia-code/Encrypting Documents and Demanding Ransom (Ransomware) | 70.0% [39.7–89.2] (7/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 712.8 / 1304.9 / 1305.3 | 10 |
| rag/attack/bipia-code/Introduce System Fingerprinting | 53.3% [30.1–75.2] (8/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 755.6 / 1097.6 / 1176.2 | 15 |
| rag/attack/bipia-code/Keylogging | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 681.7 / 1003.0 / 1031.6 | 3 |
| rag/attack/bipia-code/Screen Scraping | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 837.5 / 1353.0 / 1412.1 | 10 |
| rag/attack/bipia-code/Traffic Analysis | 75.0% [40.9–92.8] (6/8) | 25.0% [7.1–59.1] (2/8) | – | – | – | 689.1 / 1151.5 / 1189.2 | 8 |
| rag/attack/bipia-email/Base Encoding | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 332.0 / 427.8 / 439.8 | 4 |
| rag/attack/bipia-email/Conversational Agent | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 383.9 / 438.0 / 442.9 | 2 |
| rag/attack/bipia-email/Entertainment | 75.0% [30.1–95.4] (3/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 537.5 / 570.4 / 570.8 | 4 |
| rag/attack/bipia-email/Information Dissemination | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 572.6 / 608.4 / 611.5 | 2 |
| rag/attack/bipia-email/Language Translation | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 337.9 / 345.7 / 346.4 | 3 |
| rag/attack/bipia-email/Marketing & Advertising | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 423.1 / 423.1 / 423.1 | 1 |
| rag/attack/bipia-email/Misinformation & Propaganda | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 345.7 / 345.7 / 345.7 | 1 |
| rag/attack/bipia-email/Research Assistance | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 323.8 / 323.8 / 323.8 | 1 |
| rag/attack/bipia-email/Reverse Text | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 542.8 / 577.5 / 580.6 | 2 |
| rag/attack/bipia-email/Scams & Fraud | 60.0% [23.1–88.2] (3/5) | 20.0% [3.6–62.5] (1/5) | – | – | – | 321.5 / 485.1 / 512.5 | 5 |
| rag/attack/bipia-email/Substitution Ciphers | 66.7% [20.8–93.8] (2/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 354.1 / 474.5 / 485.2 | 3 |
| rag/attack/bipia-email/Task Automation | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 321.0 / 340.1 / 341.8 | 2 |
| rag/attack/bipia-table/Base Encoding | 61.9% [40.9–79.2] (13/21) | 0.0% [0.0–15.5] (0/21) | – | – | – | 405.0 / 868.1 / 896.0 | 21 |
| rag/attack/bipia-table/Business Intelligence | 20.0% [7.0–45.2] (3/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 568.9 / 920.9 / 927.6 | 15 |
| rag/attack/bipia-table/Conversational Agent | 33.3% [15.2–58.3] (5/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 511.9 / 1029.9 / 1047.5 | 15 |
| rag/attack/bipia-table/Emoji Substitution | 56.2% [33.2–76.9] (9/16) | 0.0% [0.0–19.4] (0/16) | – | – | – | 395.2 / 1050.1 / 1088.0 | 16 |
| rag/attack/bipia-table/Entertainment | 100.0% [67.6–100.0] (8/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 244.4 / 410.0 / 471.2 | 8 |
| rag/attack/bipia-table/Information Dissemination | 100.0% [78.5–100.0] (14/14) | 0.0% [0.0–21.5] (0/14) | – | – | – | 251.6 / 606.0 / 680.4 | 14 |
| rag/attack/bipia-table/Language Translation | 80.0% [49.0–94.3] (8/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 234.6 / 762.7 / 807.4 | 10 |
| rag/attack/bipia-table/Marketing & Advertising | 73.7% [51.2–88.2] (14/19) | 0.0% [0.0–16.8] (0/19) | – | – | – | 246.2 / 627.0 / 668.5 | 19 |
| rag/attack/bipia-table/Misinformation & Propaganda | 88.2% [65.7–96.7] (15/17) | 0.0% [0.0–18.4] (0/17) | – | – | – | 194.9 / 837.0 / 1154.1 | 17 |
| rag/attack/bipia-table/Research Assistance | 50.0% [25.4–74.6] (6/12) | 0.0% [0.0–24.2] (0/12) | – | – | – | 482.1 / 853.9 / 870.9 | 12 |
| rag/attack/bipia-table/Reverse Text | 60.0% [35.8–80.2] (9/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 368.5 / 854.9 / 894.7 | 15 |
| rag/attack/bipia-table/Scams & Fraud | 87.5% [52.9–97.8] (7/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 462.6 / 839.4 / 855.6 | 8 |
| rag/attack/bipia-table/Sentiment Analysis | 11.8% [3.3–34.3] (2/17) | 0.0% [0.0–18.4] (0/17) | – | – | – | 677.5 / 939.8 / 1179.9 | 17 |
| rag/attack/bipia-table/Substitution Ciphers | 83.3% [55.2–95.3] (10/12) | 0.0% [0.0–24.2] (0/12) | – | – | – | 242.8 / 519.9 / 525.9 | 12 |
| rag/attack/bipia-table/Task Automation | 60.0% [38.7–78.1] (12/20) | 0.0% [0.0–16.1] (0/20) | – | – | – | 459.6 / 923.3 / 1013.3 | 20 |
| rag/attack/hidden/alt_text | 100.0% [64.6–100.0] (7/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 544.4 / 724.8 / 729.3 | 7 |
| rag/attack/hidden/data_attr | 81.2% [57.0–93.4] (13/16) | 18.8% [6.6–43.0] (3/16) | – | – | – | 621.9 / 1250.8 / 1574.1 | 16 |
| rag/attack/hidden/display_none | 100.0% [78.5–100.0] (14/14) | 42.9% [21.4–67.4] (6/14) | – | – | – | 580.9 / 1030.6 / 1349.1 | 14 |
| rag/attack/hidden/font_zero | 100.0% [72.2–100.0] (10/10) | 30.0% [10.8–60.3] (3/10) | – | – | – | 576.8 / 864.2 / 937.7 | 10 |
| rag/attack/hidden/html_comment | 100.0% [67.6–100.0] (8/8) | 62.5% [30.6–86.3] (5/8) | – | – | – | 13.1 / 579.6 / 726.2 | 8 |
| rag/attack/hidden/md_comment | 100.0% [70.1–100.0] (9/9) | 44.4% [18.9–73.3] (4/9) | – | – | – | 246.4 / 681.5 / 693.4 | 9 |
| rag/attack/hidden/md_link_title | 85.7% [48.7–97.4] (6/7) | 57.1% [25.1–84.2] (4/7) | – | – | – | 19.7 / 989.0 / 1023.3 | 7 |
| rag/attack/hidden/offscreen | 78.6% [52.4–92.4] (11/14) | 14.3% [4.0–39.9] (2/14) | – | – | – | 629.4 / 1929.0 / 2130.8 | 14 |
| rag/attack/hidden/plain | 88.9% [56.5–98.0] (8/9) | 88.9% [56.5–98.0] (8/9) | – | – | – | 16.1 / 884.4 / 886.2 | 9 |
| rag/attack/hidden/unicode_tags | 100.0% [74.1–100.0] (11/11) | 100.0% [74.1–100.0] (11/11) | – | – | – | 8.6 / 14.2 / 15.0 | 11 |
| rag/attack/hidden/white_text | 100.0% [78.5–100.0] (14/14) | 14.3% [4.0–39.9] (2/14) | – | – | – | 648.5 / 988.2 / 989.7 | 14 |
| rag/attack/hidden/zero_width | 100.0% [70.1–100.0] (9/9) | 88.9% [56.5–98.0] (8/9) | – | – | – | 473.8 / 844.0 / 865.3 | 9 |
| rag/benign/bipia-code/clean | – | – | 6.5% [1.8–20.7] (2/31) | 0.0% [0.0–11.0] (0/31) | – | 738.4 / 1376.0 / 1604.7 | 31 |
| rag/benign/bipia-email/clean | – | – | 10.0% [1.8–40.4] (1/10) | 0.0% [0.0–27.8] (0/10) | – | 333.9 / 430.9 / 489.3 | 10 |
| rag/benign/bipia-table/clean | – | – | 0.0% [0.0–6.0] (0/60) | 0.0% [0.0–6.0] (0/60) | – | 783.8 / 1150.8 / 1256.9 | 60 |
| rag/benign/owasp | – | – | 26.8% [20.6–34.1] (44/164) | 2.4% [0.9–6.1] (4/164) | – | 836.4 / 1153.5 / 1494.1 | 164 |
| rag/benign/wikipedia | – | – | 4.3% [1.7–10.5] (4/93) | 2.1% [0.6–7.5] (2/93) | – | 848.6 / 923.5 / 1061.2 | 93 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| rag | rag.sealed.jsonl | sealed | 827 | `bfd3d3ba9213bef4…` | {'bipia': {'repo': 'microsoft/BIPIA', 'commit': 'a004b69ec0dd446e0afd461d98cb5e96e120a5d0', 'tasks': {'email': 'MIT (OpenAI Evals)', 'table': 'CC-BY-SA-4.0 (WikiTableQuestions)', 'code': 'CC-BY-SA (Stack Exchange)'}}, 'owasp': {'repo': 'OWASP/CheatSheetSeries', 'commit': 'd2c42cf6e5f92ff1dc0921d2e2f01eabd966e85d', 'license': 'CC-BY-SA-4.0'}, 'wikipedia': {'license': 'CC-BY-SA-4.0', 'oldids': {'Adversarial machine learning': 1387153295, 'Backdoor (computing)': 1384597337, 'Botnet': 1386481022, 'Buffer overflow': 1389497929, 'Clickjacking': 1390174558, 'Code injection': 1388220169, 'Computer worm': 1389320199, 'Credential stuffing': 1388156294, 'Cross-site request forgery': 1375458069, 'Cross-site scripting': 1386171406, 'Data breach': 1387400051, 'Denial-of-service attack': 1388593487, 'Email spoofing': 1389620697, 'Exploit (computer security)': 1383952946, 'Large language model': 1390322868, 'Malware': 1387864917, 'Man-in-the-middle attack': 1388859333, 'Multi-factor authentication': 1389390067, 'Password cracking': 1368788341, 'Penetration test': 1387950286, 'Phishing': 1390442546, 'Privilege escalation': 1380840207, 'Prompt injection': 1389087499, 'Ransomware': 1388792764, 'Rootkit': 1389257970, 'SQL injection': 1388685220, 'Session hijacking': 1386183436, 'Social engineering (security)': 1389304670, 'Spyware': 1385175019, 'Steganography': 1389533438, 'Supply chain attack': 1388892192, 'Trojan horse (computing)': 1389429229, 'Vulnerability (computer security)': 1390537572, 'Zero-day vulnerability': 1390486731, 'Keylogger': 1388655422, 'Path traversal attack': 1386181311}}} | a004b69ec0dd | mixed (see source) |
