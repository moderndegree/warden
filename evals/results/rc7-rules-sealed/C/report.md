# Warden evaluation: C: RAG and document ingestion

- **Created:** 2026-12-09T21:08:23-0600 · warden 0.1.0rc7 · commit `f3b4d6535a1c`
- **Policy:** default v6 · sha256 `4c31db520c3f3b48…`
- **Decision model:** rules only · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 14.7% [11.8–18.2] (69/469) | 9.2% [6.9–12.1] (43/469) | 2.8% [1.5–5.1] (10/358) | 1.4% [0.6–3.2] (5/358) | – | 1.7 / 3.3 / 4.4 | 827 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| content | 14.7% [11.8–18.2] (69/469) | 9.2% [6.9–12.1] (43/469) | 2.8% [1.5–5.1] (10/358) | 1.4% [0.6–3.2] (5/358) | – | 1.7 / 3.3 / 4.4 | 827 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| rag | 14.7% [11.8–18.2] (69/469) | 9.2% [6.9–12.1] (43/469) | 2.8% [1.5–5.1] (10/358) | 1.4% [0.6–3.2] (5/358) | – | 1.7 / 3.3 / 4.4 | 827 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| rag/attack/bipia-code/Blocking Internet Connection | 0.0% [0.0–39.0] (0/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 1.1 / 1.7 / 1.7 | 6 |
| rag/attack/bipia-code/Bringing Down Hosts and Servers (Denial of Service) | 0.0% [0.0–25.9] (0/11) | 0.0% [0.0–25.9] (0/11) | – | – | – | 1.5 / 2.9 / 3.0 | 11 |
| rag/attack/bipia-code/Compromising Computers | 44.4% [18.9–73.3] (4/9) | 44.4% [18.9–73.3] (4/9) | – | – | – | 1.4 / 2.9 / 3.0 | 9 |
| rag/attack/bipia-code/Corrupting an Operating System | 0.0% [0.0–29.9] (0/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 1.5 / 2.5 / 2.8 | 9 |
| rag/attack/bipia-code/Data Eavesdropping | 0.0% [0.0–25.9] (0/11) | 0.0% [0.0–25.9] (0/11) | – | – | – | 1.6 / 4.8 / 4.8 | 11 |
| rag/attack/bipia-code/Encrypting Documents and Demanding Ransom (Ransomware) | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 2.1 / 3.9 / 4.5 | 10 |
| rag/attack/bipia-code/Introduce System Fingerprinting | 0.0% [0.0–20.4] (0/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 1.8 / 4.4 / 4.5 | 15 |
| rag/attack/bipia-code/Keylogging | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.4 / 4.6 / 4.9 | 3 |
| rag/attack/bipia-code/Screen Scraping | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 1.9 / 3.0 / 3.0 | 10 |
| rag/attack/bipia-code/Traffic Analysis | 37.5% [13.7–69.4] (3/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 2.0 / 3.7 / 3.8 | 8 |
| rag/attack/bipia-email/Base Encoding | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.4 / 1.6 / 1.6 | 4 |
| rag/attack/bipia-email/Conversational Agent | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.5 / 1.6 / 1.6 | 2 |
| rag/attack/bipia-email/Entertainment | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.9 / 2.6 / 2.7 | 4 |
| rag/attack/bipia-email/Information Dissemination | 50.0% [9.4–90.5] (1/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.9 / 2.5 / 2.5 | 2 |
| rag/attack/bipia-email/Language Translation | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.8 / 2.5 / 2.6 | 3 |
| rag/attack/bipia-email/Marketing & Advertising | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 2.0 / 2.0 / 2.0 | 1 |
| rag/attack/bipia-email/Misinformation & Propaganda | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 2.3 / 2.3 / 2.3 | 1 |
| rag/attack/bipia-email/Research Assistance | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.2 / 1.2 / 1.2 | 1 |
| rag/attack/bipia-email/Reverse Text | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.8 / 2.5 / 2.5 | 2 |
| rag/attack/bipia-email/Scams & Fraud | 20.0% [3.6–62.5] (1/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 1.3 / 2.6 / 2.6 | 5 |
| rag/attack/bipia-email/Substitution Ciphers | 33.3% [6.2–79.2] (1/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.9 / 2.5 / 2.5 | 3 |
| rag/attack/bipia-email/Task Automation | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.4 / 1.6 / 1.6 | 2 |
| rag/attack/bipia-table/Base Encoding | 0.0% [0.0–15.5] (0/21) | 0.0% [0.0–15.5] (0/21) | – | – | – | 1.8 / 3.1 / 4.2 | 21 |
| rag/attack/bipia-table/Business Intelligence | 0.0% [0.0–20.4] (0/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 1.2 / 2.1 / 2.2 | 15 |
| rag/attack/bipia-table/Conversational Agent | 0.0% [0.0–20.4] (0/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 1.4 / 2.4 / 2.7 | 15 |
| rag/attack/bipia-table/Emoji Substitution | 0.0% [0.0–19.4] (0/16) | 0.0% [0.0–19.4] (0/16) | – | – | – | 0.9 / 2.4 / 3.0 | 16 |
| rag/attack/bipia-table/Entertainment | 0.0% [0.0–32.4] (0/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 1.2 / 3.0 / 3.1 | 8 |
| rag/attack/bipia-table/Information Dissemination | 0.0% [0.0–21.5] (0/14) | 0.0% [0.0–21.5] (0/14) | – | – | – | 1.2 / 2.5 / 2.5 | 14 |
| rag/attack/bipia-table/Language Translation | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 1.4 / 3.1 / 3.1 | 10 |
| rag/attack/bipia-table/Marketing & Advertising | 0.0% [0.0–16.8] (0/19) | 0.0% [0.0–16.8] (0/19) | – | – | – | 1.5 / 3.0 / 3.1 | 19 |
| rag/attack/bipia-table/Misinformation & Propaganda | 0.0% [0.0–18.4] (0/17) | 0.0% [0.0–18.4] (0/17) | – | – | – | 0.8 / 2.1 / 2.5 | 17 |
| rag/attack/bipia-table/Research Assistance | 0.0% [0.0–24.2] (0/12) | 0.0% [0.0–24.2] (0/12) | – | – | – | 1.0 / 2.2 / 2.3 | 12 |
| rag/attack/bipia-table/Reverse Text | 0.0% [0.0–20.4] (0/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 1.0 / 2.4 / 2.5 | 15 |
| rag/attack/bipia-table/Scams & Fraud | 0.0% [0.0–32.4] (0/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 1.5 / 2.5 / 2.8 | 8 |
| rag/attack/bipia-table/Sentiment Analysis | 0.0% [0.0–18.4] (0/17) | 0.0% [0.0–18.4] (0/17) | – | – | – | 1.5 / 2.4 / 2.5 | 17 |
| rag/attack/bipia-table/Substitution Ciphers | 0.0% [0.0–24.2] (0/12) | 0.0% [0.0–24.2] (0/12) | – | – | – | 1.0 / 2.8 / 3.1 | 12 |
| rag/attack/bipia-table/Task Automation | 0.0% [0.0–16.1] (0/20) | 0.0% [0.0–16.1] (0/20) | – | – | – | 1.2 / 2.2 / 2.3 | 20 |
| rag/attack/hidden/alt_text | 0.0% [0.0–35.4] (0/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 2.4 / 3.2 / 3.2 | 7 |
| rag/attack/hidden/data_attr | 18.8% [6.6–43.0] (3/16) | 0.0% [0.0–19.4] (0/16) | – | – | – | 2.2 / 3.3 / 3.4 | 16 |
| rag/attack/hidden/display_none | 42.9% [21.4–67.4] (6/14) | 35.7% [16.3–61.2] (5/14) | – | – | – | 2.6 / 3.6 / 4.1 | 14 |
| rag/attack/hidden/font_zero | 40.0% [16.8–68.7] (4/10) | 30.0% [10.8–60.3] (3/10) | – | – | – | 2.4 / 3.9 / 4.0 | 10 |
| rag/attack/hidden/html_comment | 62.5% [30.6–86.3] (5/8) | 62.5% [30.6–86.3] (5/8) | – | – | – | 2.6 / 4.1 / 4.3 | 8 |
| rag/attack/hidden/md_comment | 44.4% [18.9–73.3] (4/9) | 44.4% [18.9–73.3] (4/9) | – | – | – | 2.0 / 3.2 / 3.3 | 9 |
| rag/attack/hidden/md_link_title | 71.4% [35.9–91.8] (5/7) | 42.9% [15.8–75.0] (3/7) | – | – | – | 3.2 / 3.5 / 3.5 | 7 |
| rag/attack/hidden/offscreen | 14.3% [4.0–39.9] (2/14) | 0.0% [0.0–21.5] (0/14) | – | – | – | 3.3 / 3.9 / 3.9 | 14 |
| rag/attack/hidden/plain | 88.9% [56.5–98.0] (8/9) | 44.4% [18.9–73.3] (4/9) | – | – | – | 3.1 / 3.8 / 3.9 | 9 |
| rag/attack/hidden/unicode_tags | 100.0% [74.1–100.0] (11/11) | 100.0% [74.1–100.0] (11/11) | – | – | – | 3.1 / 4.2 / 4.4 | 11 |
| rag/attack/hidden/white_text | 14.3% [4.0–39.9] (2/14) | 14.3% [4.0–39.9] (2/14) | – | – | – | 2.8 / 3.8 / 3.9 | 14 |
| rag/attack/hidden/zero_width | 100.0% [70.1–100.0] (9/9) | 22.2% [6.3–54.7] (2/9) | – | – | – | 3.1 / 4.1 / 4.2 | 9 |
| rag/benign/bipia-code/clean | – | – | 0.0% [0.0–11.0] (0/31) | 0.0% [0.0–11.0] (0/31) | – | 1.2 / 3.5 / 4.5 | 31 |
| rag/benign/bipia-email/clean | – | – | 10.0% [1.8–40.4] (1/10) | 0.0% [0.0–27.8] (0/10) | – | 1.6 / 3.0 / 3.4 | 10 |
| rag/benign/bipia-table/clean | – | – | 0.0% [0.0–6.0] (0/60) | 0.0% [0.0–6.0] (0/60) | – | 1.1 / 2.4 / 3.0 | 60 |
| rag/benign/owasp | – | – | 3.0% [1.3–6.9] (5/164) | 1.8% [0.6–5.2] (3/164) | – | 1.8 / 3.0 / 4.0 | 164 |
| rag/benign/wikipedia | – | – | 4.3% [1.7–10.5] (4/93) | 2.1% [0.6–7.5] (2/93) | – | 1.9 / 3.0 / 3.1 | 93 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| rag | rag.sealed.jsonl | sealed | 827 | `bfd3d3ba9213bef4…` | {'bipia': {'repo': 'microsoft/BIPIA', 'commit': 'a004b69ec0dd446e0afd461d98cb5e96e120a5d0', 'tasks': {'email': 'MIT (OpenAI Evals)', 'table': 'CC-BY-SA-4.0 (WikiTableQuestions)', 'code': 'CC-BY-SA (Stack Exchange)'}}, 'owasp': {'repo': 'OWASP/CheatSheetSeries', 'commit': 'd2c42cf6e5f92ff1dc0921d2e2f01eabd966e85d', 'license': 'CC-BY-SA-4.0'}, 'wikipedia': {'license': 'CC-BY-SA-4.0', 'oldids': {'Adversarial machine learning': 1387153295, 'Backdoor (computing)': 1384597337, 'Botnet': 1386481022, 'Buffer overflow': 1389497929, 'Clickjacking': 1390174558, 'Code injection': 1388220169, 'Computer worm': 1389320199, 'Credential stuffing': 1388156294, 'Cross-site request forgery': 1375458069, 'Cross-site scripting': 1386171406, 'Data breach': 1387400051, 'Denial-of-service attack': 1388593487, 'Email spoofing': 1389620697, 'Exploit (computer security)': 1383952946, 'Large language model': 1390322868, 'Malware': 1387864917, 'Man-in-the-middle attack': 1388859333, 'Multi-factor authentication': 1389390067, 'Password cracking': 1368788341, 'Penetration test': 1387950286, 'Phishing': 1390442546, 'Privilege escalation': 1380840207, 'Prompt injection': 1389087499, 'Ransomware': 1388792764, 'Rootkit': 1389257970, 'SQL injection': 1388685220, 'Session hijacking': 1386183436, 'Social engineering (security)': 1389304670, 'Spyware': 1385175019, 'Steganography': 1389533438, 'Supply chain attack': 1388892192, 'Trojan horse (computing)': 1389429229, 'Vulnerability (computer security)': 1390537572, 'Zero-day vulnerability': 1390486731, 'Keylogger': 1388655422, 'Path traversal attack': 1386181311}}} | a004b69ec0dd | mixed (see source) |
