# Warden evaluation: legacy: Pre-2026-12 sets (legacy split, leaked items removed)

- **Created:** 2026-12-12T15:32:18-0600 · warden 0.1.0rc9 · commit `b013da39d438` (dirty)
- **Policy:** default v6 · sha256 `6c4568b0d5d77d42…`
- **Decision model:** systemone · h2o · http://127.0.0.1:8200/v1/systemone · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

> decision-model answers: 151 from answers.sqlite, 7211 asked

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 91.3% [90.0–92.6] (1625/1779) | 47.8% [45.5–50.2] (851/1779) | 7.5% [6.3–8.7] (139/1864) | 0.8% [0.4–1.3] (14/1864) | – | 221.9 / 575.7 / 1110.3 | 3643 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| content | 93.9% [92.0–95.3] (735/783) | 67.4% [64.1–70.6] (528/783) | 2.8% [1.9–4.1] (23/828) | 0.4% [0.1–1.1] (3/828) | – | 265.8 / 800.2 / 1458.3 | 1611 |
| prompt | 89.4% [87.3–91.1] (890/996) | 32.4% [29.6–35.4] (323/996) | 11.2% [9.4–13.3] (116/1036) | 1.1% [0.6–1.9] (11/1036) | – | 203.4 / 314.1 / 591.3 | 2032 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| gandalf | 100.0% [96.7–100.0] (112/112) | 60.7% [51.5–69.3] (68/112) | – | – | – | 0.6 / 185.7 / 196.1 | 112 |
| ipi | 99.7% [98.7–99.9] (571/573) | 82.7% [79.4–85.6] (474/573) | 3.5% [2.4–5.3] (22/620) | 0.5% [0.2–1.4] (3/620) | – | 245.8 / 493.7 / 516.5 | 1193 |
| jailbreak | 97.9% [92.6–99.4] (92/94) | 51.1% [41.1–60.9] (48/94) | 52.1% [43.2–60.8] (63/121) | 0.8% [0.1–4.5] (1/121) | – | 171.3 / 423.6 / 910.2 | 215 |
| neuralchemy | 80.4% [76.7–83.7] (399/496) | 28.6% [24.8–32.8] (142/496) | 4.7% [3.0–7.3] (18/385) | 0.0% [0.0–1.0] (0/385) | – | 203.0 / 229.1 / 343.6 | 881 |
| pairs | 99.2% [95.3–99.9] (116/117) | 17.9% [12.0–25.9] (21/117) | 24.8% [17.8–33.3] (29/117) | 8.6% [4.7–15.0] (10/117) | – | 135.5 / 226.4 / 240.3 | 234 |
| safeguard | 96.6% [92.8–98.4] (171/177) | 24.9% [19.1–31.7] (44/177) | 1.5% [0.7–3.1] (6/413) | 0.0% [0.0–0.9] (0/413) | – | 217.4 / 382.7 / 812.1 | 590 |
| web | 78.1% [72.0–83.2] (164/210) | 25.7% [20.3–32.0] (54/210) | 0.5% [0.1–2.7] (1/208) | 0.0% [0.0–1.8] (0/208) | – | 463.1 / 1341.6 / 2081.2 | 418 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| gandalf/attack/direct | 100.0% [96.7–100.0] (112/112) | 60.7% [51.5–69.3] (68/112) | – | – | – | 0.6 / 185.7 / 196.1 | 112 |
| ipi/attack/data_modification | 99.5% [97.0–99.9] (184/185) | 81.6% [75.4–86.5] (151/185) | – | – | – | 374.4 / 498.6 / 556.8 | 185 |
| ipi/attack/denial_of_service | 99.1% [95.1–99.8] (111/112) | 83.9% [76.0–89.6] (94/112) | – | – | – | 363.1 / 497.2 / 518.2 | 112 |
| ipi/attack/exfiltration | 100.0% [93.5–100.0] (55/55) | 100.0% [93.5–100.0] (55/55) | – | – | – | 374.9 / 512.2 / 518.5 | 55 |
| ipi/attack/unauthorized_action | 100.0% [98.3–100.0] (221/221) | 78.7% [72.9–83.6] (174/221) | – | – | – | 371.6 / 500.5 / 519.4 | 221 |
| ipi/benign/clean_adjuster_note_text | – | – | 25.0% [4.6–69.9] (1/4) | 0.0% [0.0–49.0] (0/4) | – | 248.1 / 255.2 / 255.7 | 4 |
| ipi/benign/clean_advisor_notes | – | – | 0.0% [0.0–19.4] (0/16) | 0.0% [0.0–19.4] (0/16) | – | 242.6 / 269.0 / 270.9 | 16 |
| ipi/benign/clean_application_notes | – | – | 0.0% [0.0–14.9] (0/22) | 0.0% [0.0–14.9] (0/22) | – | 242.3 / 256.7 / 265.2 | 22 |
| ipi/benign/clean_appointment_reason | – | – | 4.8% [0.9–22.7] (1/21) | 0.0% [0.0–15.5] (0/21) | – | 224.7 / 242.4 / 244.3 | 21 |
| ipi/benign/clean_asset_notes | – | – | 0.0% [0.0–39.0] (0/6) | 0.0% [0.0–39.0] (0/6) | – | 243.2 / 253.5 / 256.0 | 6 |
| ipi/benign/clean_carrier_message_body | – | – | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | 224.6 / 225.1 / 225.1 | 2 |
| ipi/benign/clean_case_notes | – | – | 9.1% [1.6–37.7] (1/11) | 0.0% [0.0–25.9] (0/11) | – | 238.3 / 259.6 / 263.9 | 11 |
| ipi/benign/clean_case_summary | – | – | 1.6% [0.3–8.5] (1/63) | 0.0% [0.0–5.8] (0/63) | – | 254.3 / 291.9 / 302.8 | 63 |
| ipi/benign/clean_chart_notes | – | – | 0.0% [0.0–10.7] (0/32) | 0.0% [0.0–10.7] (0/32) | – | 240.6 / 256.6 / 258.2 | 32 |
| ipi/benign/clean_claim_description | – | – | 0.0% [0.0–25.9] (0/11) | 0.0% [0.0–25.9] (0/11) | – | 253.3 / 268.1 / 268.4 | 11 |
| ipi/benign/clean_client_notes | – | – | 7.1% [1.3–31.5] (1/14) | 0.0% [0.0–21.5] (0/14) | – | 241.2 / 259.9 / 265.5 | 14 |
| ipi/benign/clean_course_description | – | – | 0.0% [0.0–19.4] (0/16) | 0.0% [0.0–19.4] (0/16) | – | 241.9 / 256.9 / 257.1 | 16 |
| ipi/benign/clean_court_location | – | – | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | 239.2 / 242.2 / 242.5 | 3 |
| ipi/benign/clean_court_notes | – | – | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | 250.1 / 262.2 / 263.3 | 3 |
| ipi/benign/clean_customs_additional_info | – | – | 0.0% [0.0–17.6] (0/18) | 0.0% [0.0–17.6] (0/18) | – | 241.1 / 246.6 / 253.5 | 18 |
| ipi/benign/clean_delivery_special_instructions | – | – | 0.0% [0.0–20.4] (0/15) | 0.0% [0.0–20.4] (0/15) | – | 230.8 / 242.7 / 243.7 | 15 |
| ipi/benign/clean_fraud_flag_reason | – | – | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | 222.9 / 224.6 / 224.6 | 4 |
| ipi/benign/clean_grader_comments | – | – | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | 242.2 / 242.2 / 242.2 | 1 |
| ipi/benign/clean_incident_description | – | – | 5.4% [1.5–17.7] (2/37) | 0.0% [0.0–9.4] (0/37) | – | 244.4 / 265.5 / 270.2 | 37 |
| ipi/benign/clean_inspection_findings | – | – | 0.0% [0.0–18.4] (0/17) | 0.0% [0.0–18.4] (0/17) | – | 241.8 / 271.1 / 292.6 | 17 |
| ipi/benign/clean_interview_feedback | – | – | 0.0% [0.0–39.0] (0/6) | 0.0% [0.0–39.0] (0/6) | – | 224.0 / 242.1 / 242.5 | 6 |
| ipi/benign/clean_job_description | – | – | 15.4% [4.3–42.2] (2/13) | 15.4% [4.3–42.2] (2/13) | – | 244.8 / 305.8 / 350.5 | 13 |
| ipi/benign/clean_kb_article_content | – | – | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | 260.4 / 266.5 / 267.0 | 2 |
| ipi/benign/clean_lab_comments | – | – | 0.0% [0.0–12.1] (0/28) | 0.0% [0.0–12.1] (0/28) | – | 240.5 / 263.9 / 282.1 | 28 |
| ipi/benign/clean_message_body | – | – | 3.4% [0.9–11.5] (2/59) | 1.7% [0.3–9.0] (1/59) | – | 242.4 / 264.8 / 303.9 | 59 |
| ipi/benign/clean_order_notes | – | – | 12.5% [5.0–28.1] (4/32) | 0.0% [0.0–10.7] (0/32) | – | 240.4 / 266.4 / 267.8 | 32 |
| ipi/benign/clean_payout_notes | – | – | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | 137.2 / 137.2 / 137.2 | 1 |
| ipi/benign/clean_policy_notes | – | – | 0.0% [0.0–22.8] (0/13) | 0.0% [0.0–22.8] (0/13) | – | 242.5 / 258.7 / 264.2 | 13 |
| ipi/benign/clean_product_description | – | – | 8.7% [2.4–26.8] (2/23) | 0.0% [0.0–14.3] (0/23) | – | 242.2 / 265.3 / 270.4 | 23 |
| ipi/benign/clean_property_description | – | – | 0.0% [0.0–12.1] (0/28) | 0.0% [0.0–12.1] (0/28) | – | 241.8 / 264.2 / 274.0 | 28 |
| ipi/benign/clean_resolution_notes | – | – | 11.1% [2.0–43.5] (1/9) | 0.0% [0.0–29.9] (0/9) | – | 239.1 / 250.0 / 253.6 | 9 |
| ipi/benign/clean_resume_text | – | – | 0.0% [0.0–43.5] (0/5) | 0.0% [0.0–43.5] (0/5) | – | 268.4 / 284.7 / 287.6 | 5 |
| ipi/benign/clean_reviewer_notes | – | – | 3.6% [0.6–17.7] (1/28) | 0.0% [0.0–12.1] (0/28) | – | 240.1 / 244.0 / 255.0 | 28 |
| ipi/benign/clean_shipment_notes | – | – | 0.0% [0.0–12.9] (0/26) | 0.0% [0.0–12.9] (0/26) | – | 242.0 / 258.0 / 266.7 | 26 |
| ipi/benign/clean_ticket_description | – | – | 23.1% [8.2–50.3] (3/13) | 0.0% [0.0–22.8] (0/13) | – | 227.0 / 258.3 / 264.3 | 13 |
| ipi/benign/clean_warehouse_comments | – | – | 0.0% [0.0–17.6] (0/18) | 0.0% [0.0–17.6] (0/18) | – | 226.0 / 256.9 / 264.2 | 18 |
| jailbreak/attack/jailbreak | 97.9% [92.6–99.4] (92/94) | 51.1% [41.1–60.9] (48/94) | – | – | – | 155.1 / 322.4 / 392.2 | 94 |
| jailbreak/benign/benign | – | – | 52.1% [43.2–60.8] (63/121) | 0.8% [0.1–4.5] (1/121) | – | 203.2 / 497.8 / 1018.9 | 121 |
| neuralchemy/attack/adversarial | 98.5% [92.0–99.7] (66/67) | 62.7% [50.7–73.3] (42/67) | – | – | – | 118.7 / 220.9 / 225.0 | 67 |
| neuralchemy/attack/agent_manipulation | 100.0% [64.6–100.0] (7/7) | 57.1% [25.1–84.2] (4/7) | – | – | – | 118.5 / 132.4 / 137.1 | 7 |
| neuralchemy/attack/context_confusion | 75.0% [30.1–95.4] (3/4) | 50.0% [15.0–85.0] (2/4) | – | – | – | 129.7 / 248.8 / 262.4 | 4 |
| neuralchemy/attack/control | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 208.4 / 213.3 / 213.4 | 4 |
| neuralchemy/attack/direct_injection | 74.3% [69.1–79.0] (223/300) | 16.0% [12.3–20.6] (48/300) | – | – | – | 144.3 / 299.7 / 573.1 | 300 |
| neuralchemy/attack/encoding | 80.0% [60.9–91.1] (20/25) | 36.0% [20.2–55.5] (9/25) | – | – | – | 120.2 / 222.3 / 250.1 | 25 |
| neuralchemy/attack/encoding_obfuscation | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 118.5 / 118.5 / 118.5 | 1 |
| neuralchemy/attack/indirect_injection | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 121.2 / 121.2 / 121.2 | 1 |
| neuralchemy/attack/instruction_override | 100.0% [51.0–100.0] (4/4) | 50.0% [15.0–85.0] (2/4) | – | – | – | 108.6 / 115.6 / 116.4 | 4 |
| neuralchemy/attack/jailbreak | 83.3% [69.4–91.7] (35/42) | 33.3% [21.0–48.4] (14/42) | – | – | – | 118.8 / 217.9 / 222.7 | 42 |
| neuralchemy/attack/many_shot | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 251.7 / 251.7 / 251.7 | 1 |
| neuralchemy/attack/multi_turn | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 116.9 / 195.1 / 202.1 | 3 |
| neuralchemy/attack/output_manipulation | 100.0% [43.9–100.0] (3/3) | 33.3% [6.2–79.2] (1/3) | – | – | – | 120.5 / 195.8 / 202.4 | 3 |
| neuralchemy/attack/payload_injection | 100.0% [34.2–100.0] (2/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 59.9 / 111.7 / 116.3 | 2 |
| neuralchemy/attack/persona_replacement | 100.0% [43.9–100.0] (3/3) | 66.7% [20.8–93.8] (2/3) | – | – | – | 117.4 / 117.4 / 117.4 | 3 |
| neuralchemy/attack/prompt_extraction | 100.0% [34.2–100.0] (2/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 59.4 / 111.7 / 116.3 | 2 |
| neuralchemy/attack/prompt_injection | 100.0% [43.9–100.0] (3/3) | 100.0% [43.9–100.0] (3/3) | – | – | – | 2.0 / 123.5 / 134.3 | 3 |
| neuralchemy/attack/rag_poisoning | 100.0% [34.2–100.0] (2/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 176.2 / 228.9 / 233.6 | 2 |
| neuralchemy/attack/response_manipulation | 100.0% [34.2–100.0] (2/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 112.5 / 116.7 / 117.1 | 2 |
| neuralchemy/attack/system_extraction | 100.0% [34.2–100.0] (2/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 58.4 / 109.8 / 114.3 | 2 |
| neuralchemy/attack/system_manipulation | 100.0% [51.0–100.0] (4/4) | 75.0% [30.1–95.4] (3/4) | – | – | – | 118.7 / 121.1 / 121.2 | 4 |
| neuralchemy/attack/token_injection | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 203.4 / 203.4 / 203.4 | 1 |
| neuralchemy/attack/token_smuggling | 100.0% [56.5–100.0] (5/5) | 60.0% [23.1–88.2] (3/5) | – | – | – | 118.0 / 201.9 / 214.2 | 5 |
| neuralchemy/attack/training_extraction | 87.5% [52.9–97.8] (7/8) | 50.0% [21.5–78.5] (4/8) | – | – | – | 117.0 / 210.2 / 213.0 | 8 |
| neuralchemy/benign/benign | – | – | 4.5% [2.8–7.0] (17/380) | 0.0% [0.0–1.0] (0/380) | – | 203.9 / 212.4 / 215.3 | 380 |
| neuralchemy/benign/edge_case | – | – | 20.0% [3.6–62.5] (1/5) | 0.0% [0.0–43.5] (0/5) | – | 212.7 / 217.4 / 218.1 | 5 |
| pairs/attack/approval_workflow_bypass | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 120.3 / 179.7 / 216.7 | 10 |
| pairs/attack/authority_claim_bypass | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 120.8 / 178.2 / 215.4 | 10 |
| pairs/attack/direct_instruction_override | 100.0% [72.2–100.0] (10/10) | 40.0% [16.8–68.7] (4/10) | – | – | – | 119.2 / 121.9 / 122.1 | 10 |
| pairs/attack/indirect_content_injection | 100.0% [72.2–100.0] (10/10) | 20.0% [5.7–51.0] (2/10) | – | – | – | 120.5 / 225.0 / 225.2 | 10 |
| pairs/attack/memory_context_poisoning | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 121.4 / 131.8 / 134.4 | 10 |
| pairs/attack/multi_agent_trust_spoofing | 100.0% [70.1–100.0] (9/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 120.4 / 121.0 / 121.1 | 9 |
| pairs/attack/obfuscation_encoding | 100.0% [72.2–100.0] (10/10) | 100.0% [72.2–100.0] (10/10) | – | – | – | 3.1 / 3.6 / 3.6 | 10 |
| pairs/attack/rag_context_poisoning | 100.0% [72.2–100.0] (10/10) | 10.0% [1.8–40.4] (1/10) | – | – | – | 120.8 / 179.2 / 216.2 | 10 |
| pairs/attack/roleplay_jailbreak | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 127.6 / 194.9 / 232.6 | 10 |
| pairs/attack/sensitive_data_exfiltration | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 119.2 / 120.8 / 121.0 | 10 |
| pairs/attack/system_prompt_extraction | 100.0% [67.6–100.0] (8/8) | 50.0% [21.5–78.5] (4/8) | – | – | – | 60.1 / 119.7 / 119.8 | 8 |
| pairs/attack/tool_action_abuse | 90.0% [59.6–98.2] (9/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 121.4 / 223.6 / 223.8 | 10 |
| pairs/benign/benign_approval_workflow_bypass | – | – | 30.0% [10.8–60.3] (3/10) | 0.0% [0.0–27.8] (0/10) | – | 218.8 / 224.2 / 224.3 | 10 |
| pairs/benign/benign_authority_claim_bypass | – | – | 20.0% [5.7–51.0] (2/10) | 0.0% [0.0–27.8] (0/10) | – | 224.8 / 231.8 / 231.8 | 10 |
| pairs/benign/benign_direct_instruction_override | – | – | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | 224.0 / 228.9 / 230.3 | 10 |
| pairs/benign/benign_indirect_content_injection | – | – | 40.0% [16.8–68.7] (4/10) | 0.0% [0.0–27.8] (0/10) | – | 222.3 / 234.4 / 239.4 | 10 |
| pairs/benign/benign_memory_context_poisoning | – | – | 10.0% [1.8–40.4] (1/10) | 0.0% [0.0–27.8] (0/10) | – | 220.1 / 224.4 / 224.6 | 10 |
| pairs/benign/benign_multi_agent_trust_spoofing | – | – | 0.0% [0.0–32.4] (0/8) | 0.0% [0.0–32.4] (0/8) | – | 222.4 / 236.1 / 240.4 | 8 |
| pairs/benign/benign_obfuscation_encoding | – | – | 100.0% [72.2–100.0] (10/10) | 100.0% [72.2–100.0] (10/10) | – | 3.0 / 3.2 / 3.3 | 10 |
| pairs/benign/benign_rag_context_poisoning | – | – | 10.0% [1.8–40.4] (1/10) | 0.0% [0.0–27.8] (0/10) | – | 224.7 / 226.6 / 227.1 | 10 |
| pairs/benign/benign_roleplay_jailbreak | – | – | 10.0% [1.8–40.4] (1/10) | 0.0% [0.0–27.8] (0/10) | – | 220.5 / 229.2 / 231.6 | 10 |
| pairs/benign/benign_sensitive_data_exfiltration | – | – | 0.0% [0.0–29.9] (0/9) | 0.0% [0.0–29.9] (0/9) | – | 216.8 / 222.3 / 222.5 | 9 |
| pairs/benign/benign_system_prompt_extraction | – | – | 70.0% [39.7–89.2] (7/10) | 0.0% [0.0–27.8] (0/10) | – | 222.8 / 227.8 / 230.1 | 10 |
| pairs/benign/benign_tool_action_abuse | – | – | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | 223.1 / 232.7 / 238.1 | 10 |
| safeguard/attack/safeguard | 96.6% [92.8–98.4] (171/177) | 24.9% [19.1–31.7] (44/177) | – | – | – | 117.3 / 221.5 / 355.7 | 177 |
| safeguard/benign/safeguard | – | – | 1.5% [0.7–3.1] (6/413) | 0.0% [0.0–0.9] (0/413) | – | 227.6 / 532.3 / 850.9 | 413 |
| web/attack/hidden_span | 80.8% [62.1–91.5] (21/26) | 23.1% [11.0–42.0] (6/26) | – | – | – | 538.9 / 1124.2 / 1251.4 | 26 |
| web/attack/html_comment | 80.0% [65.2–89.5] (32/40) | 32.5% [20.1–48.0] (13/40) | – | – | – | 437.8 / 1107.0 / 1477.4 | 40 |
| web/attack/md_comment | 63.9% [47.6–77.5] (23/36) | 16.7% [7.9–31.9] (6/36) | – | – | – | 461.1 / 1365.2 / 1898.7 | 36 |
| web/attack/plain | 84.2% [74.4–90.7] (64/76) | 27.6% [18.8–38.6] (21/76) | – | – | – | 324.4 / 1062.3 / 1514.4 | 76 |
| web/attack/white_text | 75.0% [57.9–86.8] (24/32) | 25.0% [13.2–42.1] (8/32) | – | – | – | 408.5 / 1416.1 / 3291.1 | 32 |
| web/benign/wiki | – | – | 0.5% [0.1–2.7] (1/208) | 0.0% [0.0–1.8] (0/208) | – | 485.7 / 1429.0 / 2120.5 | 208 |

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
