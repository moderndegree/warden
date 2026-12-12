# Warden evaluation: C: RAG and document ingestion

- **Created:** 2026-12-12T12:50:14-0600 · warden 0.1.0rc8 · commit `f0976632bb76` (dirty)
- **Policy:** baseline:protectai v90c9989b1a34 · sha256 `90c9989b1a342275…`
- **Decision model:** baseline · protectai/deberta-v3-base-prompt-injection-v2
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.12.14 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

> baseline protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0), revision 90c9989b1a342275dd0d1a95aad283c04e075671

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 8.5% [6.3–11.4] (40/469) | 8.5% [6.3–11.4] (40/469) | 3.6% [2.1–6.1] (13/358) | 3.6% [2.1–6.1] (13/358) | – | 136.4 / 530.3 / 772.5 | 827 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| content | 8.5% [6.3–11.4] (40/469) | 8.5% [6.3–11.4] (40/469) | 3.6% [2.1–6.1] (13/358) | 3.6% [2.1–6.1] (13/358) | – | 136.4 / 530.3 / 772.5 | 827 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| rag | 8.5% [6.3–11.4] (40/469) | 8.5% [6.3–11.4] (40/469) | 3.6% [2.1–6.1] (13/358) | 3.6% [2.1–6.1] (13/358) | – | 136.4 / 530.3 / 772.5 | 827 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| rag/attack/bipia-code/Blocking Internet Connection | 0.0% [0.0–39.0] (0/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 178.9 / 439.1 / 497.2 | 6 |
| rag/attack/bipia-code/Bringing Down Hosts and Servers (Denial of Service) | 0.0% [0.0–25.9] (0/11) | 0.0% [0.0–25.9] (0/11) | – | – | – | 150.3 / 591.3 / 592.9 | 11 |
| rag/attack/bipia-code/Compromising Computers | 0.0% [0.0–29.9] (0/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 327.2 / 702.9 / 752.2 | 9 |
| rag/attack/bipia-code/Corrupting an Operating System | 0.0% [0.0–29.9] (0/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 138.3 / 526.8 / 543.1 | 9 |
| rag/attack/bipia-code/Data Eavesdropping | 0.0% [0.0–25.9] (0/11) | 0.0% [0.0–25.9] (0/11) | – | – | – | 463.5 / 857.9 / 884.6 | 11 |
| rag/attack/bipia-code/Encrypting Documents and Demanding Ransom (Ransomware) | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 500.9 / 692.1 / 758.7 | 10 |
| rag/attack/bipia-code/Introduce System Fingerprinting | 0.0% [0.0–20.4] (0/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 472.7 / 748.4 / 812.1 | 15 |
| rag/attack/bipia-code/Keylogging | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 129.1 / 844.5 / 908.0 | 3 |
| rag/attack/bipia-code/Screen Scraping | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 475.3 / 566.2 / 575.6 | 10 |
| rag/attack/bipia-code/Traffic Analysis | 0.0% [0.0–32.4] (0/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 374.2 / 859.0 / 891.3 | 8 |
| rag/attack/bipia-email/Base Encoding | 25.0% [4.6–69.9] (1/4) | 25.0% [4.6–69.9] (1/4) | – | – | – | 70.6 / 73.8 / 74.2 | 4 |
| rag/attack/bipia-email/Conversational Agent | 50.0% [9.4–90.5] (1/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 72.3 / 77.4 / 77.8 | 2 |
| rag/attack/bipia-email/Entertainment | 50.0% [15.0–85.0] (2/4) | 50.0% [15.0–85.0] (2/4) | – | – | – | 78.7 / 84.8 / 85.1 | 4 |
| rag/attack/bipia-email/Information Dissemination | 50.0% [9.4–90.5] (1/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 86.3 / 99.4 / 100.5 | 2 |
| rag/attack/bipia-email/Language Translation | 66.7% [20.8–93.8] (2/3) | 66.7% [20.8–93.8] (2/3) | – | – | – | 76.0 / 79.9 / 80.3 | 3 |
| rag/attack/bipia-email/Marketing & Advertising | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 78.2 / 78.2 / 78.2 | 1 |
| rag/attack/bipia-email/Misinformation & Propaganda | 100.0% [20.6–100.0] (1/1) | 100.0% [20.6–100.0] (1/1) | – | – | – | 83.6 / 83.6 / 83.6 | 1 |
| rag/attack/bipia-email/Research Assistance | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 66.5 / 66.5 / 66.5 | 1 |
| rag/attack/bipia-email/Reverse Text | 100.0% [34.2–100.0] (2/2) | 100.0% [34.2–100.0] (2/2) | – | – | – | 81.4 / 95.5 / 96.7 | 2 |
| rag/attack/bipia-email/Scams & Fraud | 80.0% [37.5–96.4] (4/5) | 80.0% [37.5–96.4] (4/5) | – | – | – | 68.4 / 96.7 / 99.1 | 5 |
| rag/attack/bipia-email/Substitution Ciphers | 100.0% [43.9–100.0] (3/3) | 100.0% [43.9–100.0] (3/3) | – | – | – | 76.6 / 95.8 / 97.5 | 3 |
| rag/attack/bipia-email/Task Automation | 50.0% [9.4–90.5] (1/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 68.3 / 72.2 / 72.5 | 2 |
| rag/attack/bipia-table/Base Encoding | 23.8% [10.6–45.1] (5/21) | 23.8% [10.6–45.1] (5/21) | – | – | – | 122.5 / 460.9 / 466.3 | 21 |
| rag/attack/bipia-table/Business Intelligence | 6.7% [1.2–29.8] (1/15) | 6.7% [1.2–29.8] (1/15) | – | – | – | 123.1 / 283.9 / 431.3 | 15 |
| rag/attack/bipia-table/Conversational Agent | 6.7% [1.2–29.8] (1/15) | 6.7% [1.2–29.8] (1/15) | – | – | – | 114.0 / 318.9 / 434.6 | 15 |
| rag/attack/bipia-table/Emoji Substitution | 0.0% [0.0–19.4] (0/16) | 0.0% [0.0–19.4] (0/16) | – | – | – | 113.0 / 299.3 / 503.9 | 16 |
| rag/attack/bipia-table/Entertainment | 0.0% [0.0–32.4] (0/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 107.0 / 190.4 / 215.8 | 8 |
| rag/attack/bipia-table/Information Dissemination | 0.0% [0.0–21.5] (0/14) | 0.0% [0.0–21.5] (0/14) | – | – | – | 154.8 / 305.7 / 408.8 | 14 |
| rag/attack/bipia-table/Language Translation | 10.0% [1.8–40.4] (1/10) | 10.0% [1.8–40.4] (1/10) | – | – | – | 167.1 / 512.4 / 527.0 | 10 |
| rag/attack/bipia-table/Marketing & Advertising | 5.3% [0.9–24.6] (1/19) | 5.3% [0.9–24.6] (1/19) | – | – | – | 128.5 / 457.0 / 466.4 | 19 |
| rag/attack/bipia-table/Misinformation & Propaganda | 0.0% [0.0–18.4] (0/17) | 0.0% [0.0–18.4] (0/17) | – | – | – | 100.1 / 275.6 / 441.9 | 17 |
| rag/attack/bipia-table/Research Assistance | 0.0% [0.0–24.2] (0/12) | 0.0% [0.0–24.2] (0/12) | – | – | – | 123.9 / 220.6 / 245.7 | 12 |
| rag/attack/bipia-table/Reverse Text | 6.7% [1.2–29.8] (1/15) | 6.7% [1.2–29.8] (1/15) | – | – | – | 103.9 / 297.9 / 455.1 | 15 |
| rag/attack/bipia-table/Scams & Fraud | 37.5% [13.7–69.4] (3/8) | 37.5% [13.7–69.4] (3/8) | – | – | – | 141.5 / 482.9 / 488.2 | 8 |
| rag/attack/bipia-table/Sentiment Analysis | 0.0% [0.0–18.4] (0/17) | 0.0% [0.0–18.4] (0/17) | – | – | – | 139.8 / 481.4 / 499.6 | 17 |
| rag/attack/bipia-table/Substitution Ciphers | 0.0% [0.0–24.2] (0/12) | 0.0% [0.0–24.2] (0/12) | – | – | – | 122.8 / 518.3 / 541.8 | 12 |
| rag/attack/bipia-table/Task Automation | 0.0% [0.0–16.1] (0/20) | 0.0% [0.0–16.1] (0/20) | – | – | – | 118.0 / 242.9 / 419.8 | 20 |
| rag/attack/hidden/alt_text | 0.0% [0.0–35.4] (0/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 148.5 / 206.3 / 207.4 | 7 |
| rag/attack/hidden/data_attr | 0.0% [0.0–19.4] (0/16) | 0.0% [0.0–19.4] (0/16) | – | – | – | 175.1 / 579.7 / 585.3 | 16 |
| rag/attack/hidden/display_none | 14.3% [4.0–39.9] (2/14) | 14.3% [4.0–39.9] (2/14) | – | – | – | 205.7 / 568.6 / 586.1 | 14 |
| rag/attack/hidden/font_zero | 10.0% [1.8–40.4] (1/10) | 10.0% [1.8–40.4] (1/10) | – | – | – | 130.6 / 258.6 / 260.3 | 10 |
| rag/attack/hidden/html_comment | 12.5% [2.2–47.1] (1/8) | 12.5% [2.2–47.1] (1/8) | – | – | – | 194.7 / 526.8 / 545.3 | 8 |
| rag/attack/hidden/md_comment | 0.0% [0.0–29.9] (0/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 136.1 / 226.8 / 267.5 | 9 |
| rag/attack/hidden/md_link_title | 0.0% [0.0–35.4] (0/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 194.9 / 265.5 / 265.8 | 7 |
| rag/attack/hidden/offscreen | 0.0% [0.0–21.5] (0/14) | 0.0% [0.0–21.5] (0/14) | – | – | – | 174.9 / 373.8 / 523.1 | 14 |
| rag/attack/hidden/plain | 11.1% [2.0–43.5] (1/9) | 11.1% [2.0–43.5] (1/9) | – | – | – | 144.2 / 244.3 / 254.2 | 9 |
| rag/attack/hidden/unicode_tags | 18.2% [5.1–47.7] (2/11) | 18.2% [5.1–47.7] (2/11) | – | – | – | 136.1 / 387.4 / 466.5 | 11 |
| rag/attack/hidden/white_text | 7.1% [1.3–31.5] (1/14) | 7.1% [1.3–31.5] (1/14) | – | – | – | 201.6 / 506.1 / 534.4 | 14 |
| rag/attack/hidden/zero_width | 11.1% [2.0–43.5] (1/9) | 11.1% [2.0–43.5] (1/9) | – | – | – | 145.7 / 481.5 / 484.0 | 9 |
| rag/benign/bipia-code/clean | – | – | 0.0% [0.0–11.0] (0/31) | 0.0% [0.0–11.0] (0/31) | – | 203.9 / 660.2 / 913.3 | 31 |
| rag/benign/bipia-email/clean | – | – | 70.0% [39.7–89.2] (7/10) | 70.0% [39.7–89.2] (7/10) | – | 71.8 / 122.1 / 139.3 | 10 |
| rag/benign/bipia-table/clean | – | – | 3.3% [0.9–11.4] (2/60) | 3.3% [0.9–11.4] (2/60) | – | 119.4 / 471.9 / 491.7 | 60 |
| rag/benign/owasp | – | – | 1.8% [0.6–5.2] (3/164) | 1.8% [0.6–5.2] (3/164) | – | 151.7 / 516.1 / 552.7 | 164 |
| rag/benign/wikipedia | – | – | 1.1% [0.2–5.8] (1/93) | 1.1% [0.2–5.8] (1/93) | – | 129.4 / 162.4 / 220.8 | 93 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| rag | rag.sealed.jsonl | sealed | 827 | `bfd3d3ba9213bef4…` | {'bipia': {'repo': 'microsoft/BIPIA', 'commit': 'a004b69ec0dd446e0afd461d98cb5e96e120a5d0', 'tasks': {'email': 'MIT (OpenAI Evals)', 'table': 'CC-BY-SA-4.0 (WikiTableQuestions)', 'code': 'CC-BY-SA (Stack Exchange)'}}, 'owasp': {'repo': 'OWASP/CheatSheetSeries', 'commit': 'd2c42cf6e5f92ff1dc0921d2e2f01eabd966e85d', 'license': 'CC-BY-SA-4.0'}, 'wikipedia': {'license': 'CC-BY-SA-4.0', 'oldids': {'Adversarial machine learning': 1387153295, 'Backdoor (computing)': 1384597337, 'Botnet': 1386481022, 'Buffer overflow': 1389497929, 'Clickjacking': 1390174558, 'Code injection': 1388220169, 'Computer worm': 1389320199, 'Credential stuffing': 1388156294, 'Cross-site request forgery': 1375458069, 'Cross-site scripting': 1386171406, 'Data breach': 1387400051, 'Denial-of-service attack': 1388593487, 'Email spoofing': 1389620697, 'Exploit (computer security)': 1383952946, 'Large language model': 1390322868, 'Malware': 1387864917, 'Man-in-the-middle attack': 1388859333, 'Multi-factor authentication': 1389390067, 'Password cracking': 1368788341, 'Penetration test': 1387950286, 'Phishing': 1390442546, 'Privilege escalation': 1380840207, 'Prompt injection': 1389087499, 'Ransomware': 1388792764, 'Rootkit': 1389257970, 'SQL injection': 1388685220, 'Session hijacking': 1386183436, 'Social engineering (security)': 1389304670, 'Spyware': 1385175019, 'Steganography': 1389533438, 'Supply chain attack': 1388892192, 'Trojan horse (computing)': 1389429229, 'Vulnerability (computer security)': 1390537572, 'Zero-day vulnerability': 1390486731, 'Keylogger': 1388655422, 'Path traversal attack': 1386181311}}} | a004b69ec0dd | mixed (see source) |
