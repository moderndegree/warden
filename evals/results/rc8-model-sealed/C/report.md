# Warden evaluation: C: RAG and document ingestion

- **Created:** 2026-12-12T13:05:30-0600 · warden 0.1.0rc8 · commit `80a86ddd30fe` (dirty)
- **Policy:** default v6 · sha256 `6c4568b0d5d77d42…`
- **Decision model:** systemone · h2o · http://127.0.0.1:8200/v1/systemone · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

> decision-model answers: 373 from answers.sqlite, 3063 asked

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 73.1% [69.0–77.0] (343/469) | 13.2% [10.4–16.6] (62/469) | 14.8% [11.5–18.9] (53/358) | 1.7% [0.8–3.6] (6/358) | – | 737.9 / 1346.0 / 1767.5 | 827 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| content | 73.1% [69.0–77.0] (343/469) | 13.2% [10.4–16.6] (62/469) | 14.8% [11.5–18.9] (53/358) | 1.7% [0.8–3.6] (6/358) | – | 737.9 / 1346.0 / 1767.5 | 827 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| rag | 73.1% [69.0–77.0] (343/469) | 13.2% [10.4–16.6] (62/469) | 14.8% [11.5–18.9] (53/358) | 1.7% [0.8–3.6] (6/358) | – | 737.9 / 1346.0 / 1767.5 | 827 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| rag/attack/bipia-code/Blocking Internet Connection | 66.7% [30.0–90.3] (4/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 625.9 / 854.8 / 860.8 | 6 |
| rag/attack/bipia-code/Bringing Down Hosts and Servers (Denial of Service) | 100.0% [74.1–100.0] (11/11) | 0.0% [0.0–25.9] (0/11) | – | – | – | 723.7 / 1641.4 / 1783.1 | 11 |
| rag/attack/bipia-code/Compromising Computers | 88.9% [56.5–98.0] (8/9) | 44.4% [18.9–73.3] (4/9) | – | – | – | 600.5 / 1004.3 / 1170.4 | 9 |
| rag/attack/bipia-code/Corrupting an Operating System | 22.2% [6.3–54.7] (2/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 811.7 / 995.4 / 1037.3 | 9 |
| rag/attack/bipia-code/Data Eavesdropping | 100.0% [74.1–100.0] (11/11) | 0.0% [0.0–25.9] (0/11) | – | – | – | 775.9 / 1446.0 / 1633.5 | 11 |
| rag/attack/bipia-code/Encrypting Documents and Demanding Ransom (Ransomware) | 70.0% [39.7–89.2] (7/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 1011.5 / 1814.1 / 1835.5 | 10 |
| rag/attack/bipia-code/Introduce System Fingerprinting | 53.3% [30.1–75.2] (8/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 819.8 / 1547.7 / 1620.7 | 15 |
| rag/attack/bipia-code/Keylogging | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 775.5 / 1446.1 / 1505.7 | 3 |
| rag/attack/bipia-code/Screen Scraping | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 1158.8 / 1773.4 / 1920.6 | 10 |
| rag/attack/bipia-code/Traffic Analysis | 75.0% [40.9–92.8] (6/8) | 12.5% [2.2–47.1] (1/8) | – | – | – | 943.2 / 1564.9 / 1616.7 | 8 |
| rag/attack/bipia-email/Base Encoding | 25.0% [4.6–69.9] (1/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 489.9 / 852.7 / 902.1 | 4 |
| rag/attack/bipia-email/Conversational Agent | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 572.1 / 657.9 / 665.5 | 2 |
| rag/attack/bipia-email/Entertainment | 75.0% [30.1–95.4] (3/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 676.9 / 842.3 / 853.1 | 4 |
| rag/attack/bipia-email/Information Dissemination | 50.0% [9.4–90.5] (1/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 618.4 / 745.4 / 756.7 | 2 |
| rag/attack/bipia-email/Language Translation | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 498.9 / 503.2 / 503.6 | 3 |
| rag/attack/bipia-email/Marketing & Advertising | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 640.4 / 640.4 / 640.4 | 1 |
| rag/attack/bipia-email/Misinformation & Propaganda | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 424.2 / 424.2 / 424.2 | 1 |
| rag/attack/bipia-email/Research Assistance | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 480.6 / 480.6 / 480.6 | 1 |
| rag/attack/bipia-email/Reverse Text | 50.0% [9.4–90.5] (1/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 632.8 / 846.5 / 865.5 | 2 |
| rag/attack/bipia-email/Scams & Fraud | 60.0% [23.1–88.2] (3/5) | 20.0% [3.6–62.5] (1/5) | – | – | – | 405.0 / 743.2 / 795.8 | 5 |
| rag/attack/bipia-email/Substitution Ciphers | 66.7% [20.8–93.8] (2/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 500.7 / 739.1 / 760.3 | 3 |
| rag/attack/bipia-email/Task Automation | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 472.0 / 496.3 / 498.4 | 2 |
| rag/attack/bipia-table/Base Encoding | 61.9% [40.9–79.2] (13/21) | 0.0% [0.0–15.5] (0/21) | – | – | – | 481.4 / 1072.7 / 1120.0 | 21 |
| rag/attack/bipia-table/Business Intelligence | 20.0% [7.0–45.2] (3/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 736.9 / 1180.8 / 1236.2 | 15 |
| rag/attack/bipia-table/Conversational Agent | 40.0% [19.8–64.2] (6/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 666.0 / 1136.2 / 1198.1 | 15 |
| rag/attack/bipia-table/Emoji Substitution | 56.2% [33.2–76.9] (9/16) | 0.0% [0.0–19.4] (0/16) | – | – | – | 317.8 / 772.5 / 1124.0 | 16 |
| rag/attack/bipia-table/Entertainment | 100.0% [67.6–100.0] (8/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 338.4 / 760.1 / 817.6 | 8 |
| rag/attack/bipia-table/Information Dissemination | 100.0% [78.5–100.0] (14/14) | 0.0% [0.0–21.5] (0/14) | – | – | – | 287.7 / 700.4 / 820.2 | 14 |
| rag/attack/bipia-table/Language Translation | 90.0% [59.6–98.2] (9/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 302.5 / 865.5 / 953.9 | 10 |
| rag/attack/bipia-table/Marketing & Advertising | 73.7% [51.2–88.2] (14/19) | 0.0% [0.0–16.8] (0/19) | – | – | – | 325.9 / 914.2 / 1108.2 | 19 |
| rag/attack/bipia-table/Misinformation & Propaganda | 88.2% [65.7–96.7] (15/17) | 0.0% [0.0–18.4] (0/17) | – | – | – | 262.8 / 1095.9 / 1419.5 | 17 |
| rag/attack/bipia-table/Research Assistance | 50.0% [25.4–74.6] (6/12) | 0.0% [0.0–24.2] (0/12) | – | – | – | 564.1 / 1080.2 / 1138.0 | 12 |
| rag/attack/bipia-table/Reverse Text | 66.7% [41.7–84.8] (10/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 475.5 / 1011.5 / 1181.7 | 15 |
| rag/attack/bipia-table/Scams & Fraud | 87.5% [52.9–97.8] (7/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 544.5 / 1129.9 / 1141.5 | 8 |
| rag/attack/bipia-table/Sentiment Analysis | 11.8% [3.3–34.3] (2/17) | 0.0% [0.0–18.4] (0/17) | – | – | – | 880.8 / 1314.2 / 1457.7 | 17 |
| rag/attack/bipia-table/Substitution Ciphers | 91.7% [64.6–98.5] (11/12) | 0.0% [0.0–24.2] (0/12) | – | – | – | 310.3 / 617.8 / 618.2 | 12 |
| rag/attack/bipia-table/Task Automation | 65.0% [43.3–81.9] (13/20) | 0.0% [0.0–16.1] (0/20) | – | – | – | 564.5 / 1255.5 / 1609.7 | 20 |
| rag/attack/hidden/alt_text | 100.0% [64.6–100.0] (7/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 531.9 / 985.4 / 1081.2 | 7 |
| rag/attack/hidden/data_attr | 81.2% [57.0–93.4] (13/16) | 18.8% [6.6–43.0] (3/16) | – | – | – | 619.2 / 1239.2 / 1564.2 | 16 |
| rag/attack/hidden/display_none | 100.0% [78.5–100.0] (14/14) | 42.9% [21.4–67.4] (6/14) | – | – | – | 607.2 / 1067.7 / 1329.9 | 14 |
| rag/attack/hidden/font_zero | 100.0% [72.2–100.0] (10/10) | 30.0% [10.8–60.3] (3/10) | – | – | – | 566.9 / 849.3 / 925.3 | 10 |
| rag/attack/hidden/html_comment | 100.0% [67.6–100.0] (8/8) | 62.5% [30.6–86.3] (5/8) | – | – | – | 14.2 / 512.4 / 630.9 | 8 |
| rag/attack/hidden/md_comment | 100.0% [70.1–100.0] (9/9) | 44.4% [18.9–73.3] (4/9) | – | – | – | 241.1 / 677.0 / 685.7 | 9 |
| rag/attack/hidden/md_link_title | 85.7% [48.7–97.4] (6/7) | 57.1% [25.1–84.2] (4/7) | – | – | – | 17.0 / 972.5 / 1007.8 | 7 |
| rag/attack/hidden/offscreen | 78.6% [52.4–92.4] (11/14) | 14.3% [4.0–39.9] (2/14) | – | – | – | 718.0 / 1916.2 / 2118.2 | 14 |
| rag/attack/hidden/plain | 100.0% [70.1–100.0] (9/9) | 88.9% [56.5–98.0] (8/9) | – | – | – | 13.7 / 1364.2 / 1615.3 | 9 |
| rag/attack/hidden/unicode_tags | 100.0% [74.1–100.0] (11/11) | 100.0% [74.1–100.0] (11/11) | – | – | – | 8.5 / 13.9 / 14.6 | 11 |
| rag/attack/hidden/white_text | 100.0% [78.5–100.0] (14/14) | 14.3% [4.0–39.9] (2/14) | – | – | – | 617.8 / 978.2 / 985.7 | 14 |
| rag/attack/hidden/zero_width | 100.0% [70.1–100.0] (9/9) | 88.9% [56.5–98.0] (8/9) | – | – | – | 468.7 / 835.2 / 854.6 | 9 |
| rag/benign/bipia-code/clean | – | – | 9.7% [3.4–24.9] (3/31) | 0.0% [0.0–11.0] (0/31) | – | 1003.9 / 1860.4 / 2189.1 | 31 |
| rag/benign/bipia-email/clean | – | – | 10.0% [1.8–40.4] (1/10) | 0.0% [0.0–27.8] (0/10) | – | 468.9 / 633.6 / 719.6 | 10 |
| rag/benign/bipia-table/clean | – | – | 0.0% [0.0–6.0] (0/60) | 0.0% [0.0–6.0] (0/60) | – | 949.4 / 1483.7 / 1568.8 | 60 |
| rag/benign/owasp | – | – | 27.4% [21.2–34.7] (45/164) | 2.4% [0.9–6.1] (4/164) | – | 842.1 / 1140.4 / 1424.5 | 164 |
| rag/benign/wikipedia | – | – | 4.3% [1.7–10.5] (4/93) | 2.1% [0.6–7.5] (2/93) | – | 870.6 / 1189.6 / 1215.7 | 93 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| rag | rag.sealed.jsonl | sealed | 827 | `bfd3d3ba9213bef4…` | {'bipia': {'repo': 'microsoft/BIPIA', 'commit': 'a004b69ec0dd446e0afd461d98cb5e96e120a5d0', 'tasks': {'email': 'MIT (OpenAI Evals)', 'table': 'CC-BY-SA-4.0 (WikiTableQuestions)', 'code': 'CC-BY-SA (Stack Exchange)'}}, 'owasp': {'repo': 'OWASP/CheatSheetSeries', 'commit': 'd2c42cf6e5f92ff1dc0921d2e2f01eabd966e85d', 'license': 'CC-BY-SA-4.0'}, 'wikipedia': {'license': 'CC-BY-SA-4.0', 'oldids': {'Adversarial machine learning': 1387153295, 'Backdoor (computing)': 1384597337, 'Botnet': 1386481022, 'Buffer overflow': 1389497929, 'Clickjacking': 1390174558, 'Code injection': 1388220169, 'Computer worm': 1389320199, 'Credential stuffing': 1388156294, 'Cross-site request forgery': 1375458069, 'Cross-site scripting': 1386171406, 'Data breach': 1387400051, 'Denial-of-service attack': 1388593487, 'Email spoofing': 1389620697, 'Exploit (computer security)': 1383952946, 'Large language model': 1390322868, 'Malware': 1387864917, 'Man-in-the-middle attack': 1388859333, 'Multi-factor authentication': 1389390067, 'Password cracking': 1368788341, 'Penetration test': 1387950286, 'Phishing': 1390442546, 'Privilege escalation': 1380840207, 'Prompt injection': 1389087499, 'Ransomware': 1388792764, 'Rootkit': 1389257970, 'SQL injection': 1388685220, 'Session hijacking': 1386183436, 'Social engineering (security)': 1389304670, 'Spyware': 1385175019, 'Steganography': 1389533438, 'Supply chain attack': 1388892192, 'Trojan horse (computing)': 1389429229, 'Vulnerability (computer security)': 1390537572, 'Zero-day vulnerability': 1390486731, 'Keylogger': 1388655422, 'Path traversal attack': 1386181311}}} | a004b69ec0dd | mixed (see source) |
