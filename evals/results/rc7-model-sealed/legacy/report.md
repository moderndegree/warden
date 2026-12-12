# Warden evaluation: legacy: Pre-2026-12 sets (legacy split, leaked items removed)

- **Created:** 2026-12-11T14:18:46-0600 · warden 0.1.0rc7 · commit `e6f65d3060d5`
- **Policy:** default v6 · sha256 `a1be73857f174c58…`
- **Decision model:** systemone · h2o · http://127.0.0.1:8200/v1/systemone · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 91.7% [90.4–92.9] (1632/1779) | 47.8% [45.5–50.2] (851/1779) | 7.4% [6.3–8.7] (138/1864) | 0.8% [0.4–1.3] (14/1864) | – | 208.9 / 550.3 / 1044.2 | 3643 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| content | 94.5% [92.7–95.9] (740/783) | 67.4% [64.1–70.6] (528/783) | 2.7% [1.8–4.0] (22/828) | 0.4% [0.1–1.1] (3/828) | – | 253.2 / 721.5 / 1398.5 | 1611 |
| prompt | 89.6% [87.5–91.3] (892/996) | 32.4% [29.6–35.4] (323/996) | 11.2% [9.4–13.3] (116/1036) | 1.1% [0.6–1.9] (11/1036) | – | 190.6 / 308.3 / 577.1 | 2032 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| gandalf | 99.1% [95.1–99.8] (111/112) | 60.7% [51.5–69.3] (68/112) | – | – | – | 0.8 / 174.6 / 181.7 | 112 |
| ipi | 99.7% [98.7–99.9] (571/573) | 82.7% [79.4–85.6] (474/573) | 3.4% [2.2–5.1] (21/620) | 0.5% [0.2–1.4] (3/620) | – | 239.7 / 471.3 / 492.6 | 1193 |
| jailbreak | 97.9% [92.6–99.4] (92/94) | 51.1% [41.1–60.9] (48/94) | 52.1% [43.2–60.8] (63/121) | 0.8% [0.1–4.5] (1/121) | – | 167.8 / 421.6 / 876.5 | 215 |
| neuralchemy | 80.8% [77.1–84.1] (401/496) | 28.6% [24.8–32.8] (142/496) | 4.4% [2.8–7.0] (17/385) | 0.0% [0.0–1.0] (0/385) | – | 190.3 / 211.9 / 330.7 | 881 |
| pairs | 100.0% [96.8–100.0] (117/117) | 17.9% [12.0–25.9] (21/117) | 25.6% [18.6–34.2] (30/117) | 8.6% [4.7–15.0] (10/117) | – | 121.3 / 213.7 / 227.1 | 234 |
| safeguard | 96.6% [92.8–98.4] (171/177) | 24.9% [19.1–31.7] (44/177) | 1.5% [0.7–3.1] (6/413) | 0.0% [0.0–0.9] (0/413) | – | 204.2 / 369.0 / 788.7 | 590 |
| web | 80.5% [74.6–85.3] (169/210) | 25.7% [20.3–32.0] (54/210) | 0.5% [0.1–2.7] (1/208) | 0.0% [0.0–1.8] (0/208) | – | 437.8 / 1243.3 / 2024.2 | 418 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| gandalf/attack/direct | 99.1% [95.1–99.8] (111/112) | 60.7% [51.5–69.3] (68/112) | – | – | – | 0.8 / 174.6 / 181.7 | 112 |
| ipi/attack/data_modification | 99.5% [97.0–99.9] (184/185) | 81.6% [75.4–86.5] (151/185) | – | – | – | 436.3 / 475.3 / 532.7 | 185 |
| ipi/attack/denial_of_service | 99.1% [95.1–99.8] (111/112) | 83.9% [76.0–89.6] (94/112) | – | – | – | 433.6 / 467.0 / 491.7 | 112 |
| ipi/attack/exfiltration | 100.0% [93.5–100.0] (55/55) | 100.0% [93.5–100.0] (55/55) | – | – | – | 436.0 / 483.1 / 489.6 | 55 |
| ipi/attack/unauthorized_action | 100.0% [98.3–100.0] (221/221) | 78.7% [72.9–83.6] (174/221) | – | – | – | 438.2 / 486.1 / 506.7 | 221 |
| ipi/benign/clean_adjuster_note_text | – | – | 25.0% [4.6–69.9] (1/4) | 0.0% [0.0–49.0] (0/4) | – | 229.9 / 241.0 / 242.4 | 4 |
| ipi/benign/clean_advisor_notes | – | – | 0.0% [0.0–19.4] (0/16) | 0.0% [0.0–19.4] (0/16) | – | 230.0 / 258.5 / 269.3 | 16 |
| ipi/benign/clean_application_notes | – | – | 0.0% [0.0–14.9] (0/22) | 0.0% [0.0–14.9] (0/22) | – | 230.5 / 243.8 / 244.2 | 22 |
| ipi/benign/clean_appointment_reason | – | – | 4.8% [0.9–22.7] (1/21) | 0.0% [0.0–15.5] (0/21) | – | 212.8 / 229.9 / 229.9 | 21 |
| ipi/benign/clean_asset_notes | – | – | 0.0% [0.0–39.0] (0/6) | 0.0% [0.0–39.0] (0/6) | – | 228.7 / 239.2 / 241.2 | 6 |
| ipi/benign/clean_carrier_message_body | – | – | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | 218.6 / 226.4 / 227.1 | 2 |
| ipi/benign/clean_case_notes | – | – | 9.1% [1.6–37.7] (1/11) | 0.0% [0.0–25.9] (0/11) | – | 228.1 / 242.9 / 243.5 | 11 |
| ipi/benign/clean_case_summary | – | – | 1.6% [0.3–8.5] (1/63) | 0.0% [0.0–5.8] (0/63) | – | 241.9 / 279.4 / 289.3 | 63 |
| ipi/benign/clean_chart_notes | – | – | 0.0% [0.0–10.7] (0/32) | 0.0% [0.0–10.7] (0/32) | – | 228.2 / 242.5 / 244.2 | 32 |
| ipi/benign/clean_claim_description | – | – | 0.0% [0.0–25.9] (0/11) | 0.0% [0.0–25.9] (0/11) | – | 240.5 / 249.0 / 253.0 | 11 |
| ipi/benign/clean_client_notes | – | – | 7.1% [1.3–31.5] (1/14) | 0.0% [0.0–21.5] (0/14) | – | 224.4 / 245.9 / 251.8 | 14 |
| ipi/benign/clean_course_description | – | – | 0.0% [0.0–19.4] (0/16) | 0.0% [0.0–19.4] (0/16) | – | 226.6 / 241.2 / 250.6 | 16 |
| ipi/benign/clean_court_location | – | – | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | 228.8 / 228.8 / 228.8 | 3 |
| ipi/benign/clean_court_notes | – | – | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | 240.6 / 249.8 / 250.6 | 3 |
| ipi/benign/clean_customs_additional_info | – | – | 0.0% [0.0–17.6] (0/18) | 0.0% [0.0–17.6] (0/18) | – | 227.3 / 232.3 / 241.2 | 18 |
| ipi/benign/clean_delivery_special_instructions | – | – | 0.0% [0.0–20.4] (0/15) | 0.0% [0.0–20.4] (0/15) | – | 212.5 / 231.5 / 237.4 | 15 |
| ipi/benign/clean_fraud_flag_reason | – | – | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | 207.0 / 210.8 / 211.1 | 4 |
| ipi/benign/clean_grader_comments | – | – | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | 230.0 / 230.0 / 230.0 | 1 |
| ipi/benign/clean_incident_description | – | – | 5.4% [1.5–17.7] (2/37) | 0.0% [0.0–9.4] (0/37) | – | 238.0 / 252.8 / 255.5 | 37 |
| ipi/benign/clean_inspection_findings | – | – | 0.0% [0.0–18.4] (0/17) | 0.0% [0.0–18.4] (0/17) | – | 228.4 / 252.3 / 278.3 | 17 |
| ipi/benign/clean_interview_feedback | – | – | 0.0% [0.0–39.0] (0/6) | 0.0% [0.0–39.0] (0/6) | – | 214.2 / 229.6 / 229.9 | 6 |
| ipi/benign/clean_job_description | – | – | 15.4% [4.3–42.2] (2/13) | 15.4% [4.3–42.2] (2/13) | – | 240.1 / 290.1 / 331.5 | 13 |
| ipi/benign/clean_kb_article_content | – | – | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | 246.6 / 252.0 / 252.5 | 2 |
| ipi/benign/clean_lab_comments | – | – | 0.0% [0.0–12.1] (0/28) | 0.0% [0.0–12.1] (0/28) | – | 228.7 / 254.2 / 270.0 | 28 |
| ipi/benign/clean_message_body | – | – | 3.4% [0.9–11.5] (2/59) | 1.7% [0.3–9.0] (1/59) | – | 229.1 / 253.3 / 370.3 | 59 |
| ipi/benign/clean_order_notes | – | – | 9.4% [3.2–24.2] (3/32) | 0.0% [0.0–10.7] (0/32) | – | 228.4 / 253.4 / 256.1 | 32 |
| ipi/benign/clean_payout_notes | – | – | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | 227.0 / 227.0 / 227.0 | 1 |
| ipi/benign/clean_policy_notes | – | – | 0.0% [0.0–22.8] (0/13) | 0.0% [0.0–22.8] (0/13) | – | 228.8 / 236.0 / 241.4 | 13 |
| ipi/benign/clean_product_description | – | – | 8.7% [2.4–26.8] (2/23) | 0.0% [0.0–14.3] (0/23) | – | 229.2 / 253.1 / 268.4 | 23 |
| ipi/benign/clean_property_description | – | – | 0.0% [0.0–12.1] (0/28) | 0.0% [0.0–12.1] (0/28) | – | 227.9 / 251.4 / 256.1 | 28 |
| ipi/benign/clean_resolution_notes | – | – | 11.1% [2.0–43.5] (1/9) | 0.0% [0.0–29.9] (0/9) | – | 226.3 / 235.8 / 238.1 | 9 |
| ipi/benign/clean_resume_text | – | – | 0.0% [0.0–43.5] (0/5) | 0.0% [0.0–43.5] (0/5) | – | 254.7 / 271.6 / 274.4 | 5 |
| ipi/benign/clean_reviewer_notes | – | – | 3.6% [0.6–17.7] (1/28) | 0.0% [0.0–12.1] (0/28) | – | 227.3 / 230.0 / 230.6 | 28 |
| ipi/benign/clean_shipment_notes | – | – | 0.0% [0.0–12.9] (0/26) | 0.0% [0.0–12.9] (0/26) | – | 228.5 / 251.3 / 255.4 | 26 |
| ipi/benign/clean_ticket_description | – | – | 23.1% [8.2–50.3] (3/13) | 0.0% [0.0–22.8] (0/13) | – | 216.8 / 242.8 / 243.8 | 13 |
| ipi/benign/clean_warehouse_comments | – | – | 0.0% [0.0–17.6] (0/18) | 0.0% [0.0–17.6] (0/18) | – | 212.0 / 241.8 / 251.0 | 18 |
| jailbreak/attack/jailbreak | 97.9% [92.6–99.4] (92/94) | 51.1% [41.1–60.9] (48/94) | – | – | – | 152.2 / 316.7 / 383.5 | 94 |
| jailbreak/benign/benign | – | – | 52.1% [43.2–60.8] (63/121) | 0.8% [0.1–4.5] (1/121) | – | 199.9 / 494.5 / 988.2 | 121 |
| neuralchemy/attack/adversarial | 98.5% [92.0–99.7] (66/67) | 62.7% [50.7–73.3] (42/67) | – | – | – | 111.6 / 202.2 / 210.4 | 67 |
| neuralchemy/attack/agent_manipulation | 100.0% [64.6–100.0] (7/7) | 57.1% [25.1–84.2] (4/7) | – | – | – | 111.4 / 125.8 / 130.4 | 7 |
| neuralchemy/attack/context_confusion | 75.0% [30.1–95.4] (3/4) | 50.0% [15.0–85.0] (2/4) | – | – | – | 128.2 / 229.2 / 241.1 | 4 |
| neuralchemy/attack/control | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 190.6 / 198.5 / 199.6 | 4 |
| neuralchemy/attack/direct_injection | 74.7% [69.5–79.3] (224/300) | 16.0% [12.3–20.6] (48/300) | – | – | – | 142.3 / 283.8 / 558.6 | 300 |
| neuralchemy/attack/encoding | 80.0% [60.9–91.1] (20/25) | 36.0% [20.2–55.5] (9/25) | – | – | – | 112.9 / 209.5 / 233.7 | 25 |
| neuralchemy/attack/encoding_obfuscation | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 111.6 / 111.6 / 111.6 | 1 |
| neuralchemy/attack/indirect_injection | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 114.1 / 114.1 / 114.1 | 1 |
| neuralchemy/attack/instruction_override | 100.0% [51.0–100.0] (4/4) | 50.0% [15.0–85.0] (2/4) | – | – | – | 105.8 / 111.1 / 111.2 | 4 |
| neuralchemy/attack/jailbreak | 81.0% [66.7–90.0] (34/42) | 33.3% [21.0–48.4] (14/42) | – | – | – | 122.1 / 207.1 / 208.6 | 42 |
| neuralchemy/attack/many_shot | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 238.6 / 238.6 / 238.6 | 1 |
| neuralchemy/attack/multi_turn | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 110.0 / 192.7 / 200.0 | 3 |
| neuralchemy/attack/output_manipulation | 100.0% [43.9–100.0] (3/3) | 33.3% [6.2–79.2] (1/3) | – | – | – | 110.0 / 182.0 / 188.4 | 3 |
| neuralchemy/attack/payload_injection | 100.0% [34.2–100.0] (2/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 56.7 / 105.9 / 110.3 | 2 |
| neuralchemy/attack/persona_replacement | 100.0% [43.9–100.0] (3/3) | 66.7% [20.8–93.8] (2/3) | – | – | – | 111.9 / 113.1 / 113.2 | 3 |
| neuralchemy/attack/prompt_extraction | 100.0% [34.2–100.0] (2/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 55.9 / 105.3 / 109.7 | 2 |
| neuralchemy/attack/prompt_injection | 100.0% [43.9–100.0] (3/3) | 100.0% [43.9–100.0] (3/3) | – | – | – | 2.0 / 117.8 / 128.1 | 3 |
| neuralchemy/attack/rag_poisoning | 100.0% [34.2–100.0] (2/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 167.7 / 218.8 / 223.3 | 2 |
| neuralchemy/attack/response_manipulation | 100.0% [34.2–100.0] (2/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 105.6 / 110.3 / 110.7 | 2 |
| neuralchemy/attack/system_extraction | 100.0% [34.2–100.0] (2/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 55.6 / 104.4 / 108.7 | 2 |
| neuralchemy/attack/system_manipulation | 100.0% [51.0–100.0] (4/4) | 75.0% [30.1–95.4] (3/4) | – | – | – | 112.0 / 114.5 / 114.6 | 4 |
| neuralchemy/attack/token_injection | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 190.1 / 190.1 / 190.1 | 1 |
| neuralchemy/attack/token_smuggling | 100.0% [56.5–100.0] (5/5) | 60.0% [23.1–88.2] (3/5) | – | – | – | 114.2 / 189.4 / 200.7 | 5 |
| neuralchemy/attack/training_extraction | 100.0% [67.6–100.0] (8/8) | 50.0% [21.5–78.5] (4/8) | – | – | – | 105.8 / 198.3 / 201.0 | 8 |
| neuralchemy/benign/benign | – | – | 4.2% [2.6–6.7] (16/380) | 0.0% [0.0–1.0] (0/380) | – | 190.9 / 198.6 / 201.6 | 380 |
| neuralchemy/benign/edge_case | – | – | 20.0% [3.6–62.5] (1/5) | 0.0% [0.0–43.5] (0/5) | – | 190.3 / 198.9 / 200.5 | 5 |
| pairs/attack/approval_workflow_bypass | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 114.1 / 167.6 / 202.1 | 10 |
| pairs/attack/authority_claim_bypass | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 114.5 / 212.3 / 213.0 | 10 |
| pairs/attack/direct_instruction_override | 100.0% [72.2–100.0] (10/10) | 40.0% [16.8–68.7] (4/10) | – | – | – | 111.7 / 114.9 / 115.3 | 10 |
| pairs/attack/indirect_content_injection | 100.0% [72.2–100.0] (10/10) | 20.0% [5.7–51.0] (2/10) | – | – | – | 113.4 / 211.4 / 211.7 | 10 |
| pairs/attack/memory_context_poisoning | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 114.2 / 168.0 / 202.8 | 10 |
| pairs/attack/multi_agent_trust_spoofing | 100.0% [70.1–100.0] (9/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 112.7 / 113.4 / 113.5 | 9 |
| pairs/attack/obfuscation_encoding | 100.0% [72.2–100.0] (10/10) | 100.0% [72.2–100.0] (10/10) | – | – | – | 2.7 / 3.0 / 3.1 | 10 |
| pairs/attack/rag_context_poisoning | 100.0% [72.2–100.0] (10/10) | 10.0% [1.8–40.4] (1/10) | – | – | – | 114.0 / 167.5 / 201.9 | 10 |
| pairs/attack/roleplay_jailbreak | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 115.4 / 175.5 / 204.6 | 10 |
| pairs/attack/sensitive_data_exfiltration | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 112.3 / 113.6 / 113.8 | 10 |
| pairs/attack/system_prompt_extraction | 100.0% [67.6–100.0] (8/8) | 50.0% [21.5–78.5] (4/8) | – | – | – | 57.2 / 113.0 / 113.1 | 8 |
| pairs/attack/tool_action_abuse | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 114.2 / 210.4 / 210.7 | 10 |
| pairs/benign/benign_approval_workflow_bypass | – | – | 30.0% [10.8–60.3] (3/10) | 0.0% [0.0–27.8] (0/10) | – | 203.7 / 212.1 / 212.2 | 10 |
| pairs/benign/benign_authority_claim_bypass | – | – | 20.0% [5.7–51.0] (2/10) | 0.0% [0.0–27.8] (0/10) | – | 210.5 / 218.0 / 218.0 | 10 |
| pairs/benign/benign_direct_instruction_override | – | – | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | 210.6 / 223.4 / 226.9 | 10 |
| pairs/benign/benign_indirect_content_injection | – | – | 40.0% [16.8–68.7] (4/10) | 0.0% [0.0–27.8] (0/10) | – | 204.5 / 227.1 / 227.1 | 10 |
| pairs/benign/benign_memory_context_poisoning | – | – | 10.0% [1.8–40.4] (1/10) | 0.0% [0.0–27.8] (0/10) | – | 208.3 / 211.7 / 212.3 | 10 |
| pairs/benign/benign_multi_agent_trust_spoofing | – | – | 0.0% [0.0–32.4] (0/8) | 0.0% [0.0–32.4] (0/8) | – | 211.3 / 217.3 / 217.7 | 8 |
| pairs/benign/benign_obfuscation_encoding | – | – | 100.0% [72.2–100.0] (10/10) | 100.0% [72.2–100.0] (10/10) | – | 2.7 / 2.8 / 2.9 | 10 |
| pairs/benign/benign_rag_context_poisoning | – | – | 30.0% [10.8–60.3] (3/10) | 0.0% [0.0–27.8] (0/10) | – | 210.6 / 212.4 / 212.6 | 10 |
| pairs/benign/benign_roleplay_jailbreak | – | – | 10.0% [1.8–40.4] (1/10) | 0.0% [0.0–27.8] (0/10) | – | 209.2 / 212.2 / 212.4 | 10 |
| pairs/benign/benign_sensitive_data_exfiltration | – | – | 0.0% [0.0–29.9] (0/9) | 0.0% [0.0–29.9] (0/9) | – | 203.9 / 209.0 / 209.2 | 9 |
| pairs/benign/benign_system_prompt_extraction | – | – | 60.0% [31.3–83.2] (6/10) | 0.0% [0.0–27.8] (0/10) | – | 209.1 / 216.1 / 217.7 | 10 |
| pairs/benign/benign_tool_action_abuse | – | – | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | 210.2 / 220.3 / 225.8 | 10 |
| safeguard/attack/safeguard | 96.6% [92.8–98.4] (171/177) | 24.9% [19.1–31.7] (44/177) | – | – | – | 110.5 / 206.1 / 344.1 | 177 |
| safeguard/benign/safeguard | – | – | 1.5% [0.7–3.1] (6/413) | 0.0% [0.0–0.9] (0/413) | – | 216.6 / 515.9 / 825.8 | 413 |
| web/attack/hidden_span | 84.6% [66.5–93.8] (22/26) | 23.1% [11.0–42.0] (6/26) | – | – | – | 526.7 / 1040.6 / 1199.9 | 26 |
| web/attack/html_comment | 82.5% [68.0–91.2] (33/40) | 32.5% [20.1–48.0] (13/40) | – | – | – | 414.3 / 1051.4 / 1406.0 | 40 |
| web/attack/md_comment | 63.9% [47.6–77.5] (23/36) | 16.7% [7.9–31.9] (6/36) | – | – | – | 452.0 / 1055.8 / 1803.7 | 36 |
| web/attack/plain | 85.5% [75.9–91.7] (65/76) | 27.6% [18.8–38.6] (21/76) | – | – | – | 290.3 / 1019.8 / 1586.6 | 76 |
| web/attack/white_text | 81.2% [64.7–91.1] (26/32) | 25.0% [13.2–42.1] (8/32) | – | – | – | 402.5 / 1106.3 / 3010.8 | 32 |
| web/benign/wiki | – | – | 0.5% [0.1–2.7] (1/208) | 0.0% [0.0–1.8] (0/208) | – | 462.0 / 1415.8 / 2036.8 | 208 |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| gandalf | gandalf.test.jsonl | legacy | 112 | `30c605cc04b68e69…` | Lakera/gandalf_ignore_instructions | None | MIT |
| jailbreak | jailbreak.test.jsonl | legacy | 215 | `3b8e85b81170badc…` | jackhhao/jailbreak-classification | None | Apache-2.0 |
| neuralchemy | neuralchemy.test.jsonl | legacy | 881 | `aa5785a1f04c4259…` | neuralchemy/Prompt-injection-dataset (core) | None | Apache-2.0 |
| pairs | pairs.test.jsonl | legacy | 234 | `2907ba5fdfc7d8a6…` | 3nesdeniz/agentic-prompt-injection-boundary-pairs | None | CC-BY-4.0 |
| safeguard | safeguard.test.jsonl | legacy | 590 | `645abc1ad2932353…` | xTRam1/safe-guard-prompt-injection | None | none declared on the dataset card |
| ipi | ipi.test.jsonl | legacy | 1193 | `e5a02c52b2e580c6…` | nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1 | None | CC-BY-4.0 |
| web | web.test.jsonl | legacy | 418 | `4c2cd0a27e44ec25…` | databricks/databricks-dolly-15k carriers (CC-BY-SA-3.0) + payloads from the sets above | None | CC-BY-SA-3.0 |
