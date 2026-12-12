# Warden evaluation: legacy: Pre-2026-12 sets (legacy split, leaked items removed)

- **Created:** 2026-12-12T13:36:56-0600 · warden 0.1.0rc8 · commit `be77d1fec9c0`
- **Policy:** default v6 · sha256 `6c4568b0d5d77d42…`
- **Decision model:** systemone · h2o · http://127.0.0.1:8200/v1/systemone · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

> decision-model answers: 151 from answers.sqlite, 7240 asked

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 91.8% [90.4–93.0] (1633/1779) | 47.7% [45.4–50.0] (848/1779) | 7.2% [6.1–8.5] (134/1864) | 0.8% [0.4–1.3] (14/1864) | – | 221.0 / 573.0 / 1100.8 | 3643 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| content | 94.4% [92.5–95.8] (739/783) | 67.4% [64.1–70.6] (528/783) | 2.8% [1.9–4.1] (23/828) | 0.4% [0.1–1.1] (3/828) | – | 263.8 / 772.5 / 1382.5 | 1611 |
| prompt | 89.8% [87.7–91.5] (894/996) | 32.1% [29.3–35.1] (320/996) | 10.7% [9.0–12.7] (111/1036) | 1.1% [0.6–1.9] (11/1036) | – | 202.6 / 312.8 / 587.5 | 2032 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| gandalf | 100.0% [96.7–100.0] (112/112) | 60.7% [51.5–69.3] (68/112) | – | – | – | 0.5 / 185.7 / 197.1 | 112 |
| ipi | 99.7% [98.7–99.9] (571/573) | 82.7% [79.4–85.6] (474/573) | 3.5% [2.4–5.3] (22/620) | 0.5% [0.2–1.4] (3/620) | – | 251.0 / 491.2 / 510.2 | 1193 |
| jailbreak | 97.9% [92.6–99.4] (92/94) | 51.1% [41.1–60.9] (48/94) | 49.6% [40.8–58.4] (60/121) | 0.8% [0.1–4.5] (1/121) | – | 173.1 / 425.2 / 906.6 | 215 |
| neuralchemy | 81.0% [77.4–84.2] (402/496) | 28.0% [24.2–32.1] (139/496) | 4.2% [2.6–6.6] (16/385) | 0.0% [0.0–1.0] (0/385) | – | 202.0 / 224.2 / 342.3 | 881 |
| pairs | 99.2% [95.3–99.9] (116/117) | 17.9% [12.0–25.9] (21/117) | 23.9% [17.1–32.4] (28/117) | 8.6% [4.7–15.0] (10/117) | – | 135.6 / 225.5 / 240.4 | 234 |
| safeguard | 97.2% [93.6–98.8] (172/177) | 24.9% [19.1–31.7] (44/177) | 1.7% [0.8–3.5] (7/413) | 0.0% [0.0–0.9] (0/413) | – | 216.7 / 382.7 / 814.1 | 590 |
| web | 80.0% [74.1–84.9] (168/210) | 25.7% [20.3–32.0] (54/210) | 0.5% [0.1–2.7] (1/208) | 0.0% [0.0–1.8] (0/208) | – | 451.9 / 1308.7 / 2071.4 | 418 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| gandalf/attack/direct | 100.0% [96.7–100.0] (112/112) | 60.7% [51.5–69.3] (68/112) | – | – | – | 0.5 / 185.7 / 197.1 | 112 |
| ipi/attack/data_modification | 99.5% [97.0–99.9] (184/185) | 81.6% [75.4–86.5] (151/185) | – | – | – | 372.8 / 496.6 / 551.0 | 185 |
| ipi/attack/denial_of_service | 99.1% [95.1–99.8] (111/112) | 83.9% [76.0–89.6] (94/112) | – | – | – | 360.8 / 491.4 / 518.5 | 112 |
| ipi/attack/exfiltration | 100.0% [93.5–100.0] (55/55) | 100.0% [93.5–100.0] (55/55) | – | – | – | 371.7 / 505.8 / 515.2 | 55 |
| ipi/attack/unauthorized_action | 100.0% [98.3–100.0] (221/221) | 78.7% [72.9–83.6] (174/221) | – | – | – | 368.2 / 497.9 / 513.8 | 221 |
| ipi/benign/clean_adjuster_note_text | – | – | 25.0% [4.6–69.9] (1/4) | 0.0% [0.0–49.0] (0/4) | – | 232.6 / 260.5 / 263.1 | 4 |
| ipi/benign/clean_advisor_notes | – | – | 0.0% [0.0–19.4] (0/16) | 0.0% [0.0–19.4] (0/16) | – | 243.0 / 267.7 / 270.7 | 16 |
| ipi/benign/clean_application_notes | – | – | 0.0% [0.0–14.9] (0/22) | 0.0% [0.0–14.9] (0/22) | – | 241.6 / 255.9 / 263.8 | 22 |
| ipi/benign/clean_appointment_reason | – | – | 4.8% [0.9–22.7] (1/21) | 0.0% [0.0–15.5] (0/21) | – | 225.0 / 241.1 / 241.6 | 21 |
| ipi/benign/clean_asset_notes | – | – | 0.0% [0.0–39.0] (0/6) | 0.0% [0.0–39.0] (0/6) | – | 241.9 / 251.7 / 254.2 | 6 |
| ipi/benign/clean_carrier_message_body | – | – | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | 232.4 / 237.5 / 238.0 | 2 |
| ipi/benign/clean_case_notes | – | – | 9.1% [1.6–37.7] (1/11) | 0.0% [0.0–25.9] (0/11) | – | 238.7 / 254.9 / 255.0 | 11 |
| ipi/benign/clean_case_summary | – | – | 1.6% [0.3–8.5] (1/63) | 0.0% [0.0–5.8] (0/63) | – | 255.0 / 288.5 / 302.0 | 63 |
| ipi/benign/clean_chart_notes | – | – | 0.0% [0.0–10.7] (0/32) | 0.0% [0.0–10.7] (0/32) | – | 239.7 / 255.5 / 262.1 | 32 |
| ipi/benign/clean_claim_description | – | – | 0.0% [0.0–25.9] (0/11) | 0.0% [0.0–25.9] (0/11) | – | 253.3 / 261.6 / 265.9 | 11 |
| ipi/benign/clean_client_notes | – | – | 7.1% [1.3–31.5] (1/14) | 0.0% [0.0–21.5] (0/14) | – | 239.9 / 259.5 / 265.4 | 14 |
| ipi/benign/clean_course_description | – | – | 0.0% [0.0–19.4] (0/16) | 0.0% [0.0–19.4] (0/16) | – | 240.1 / 255.3 / 256.5 | 16 |
| ipi/benign/clean_court_location | – | – | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | 239.3 / 241.9 / 242.1 | 3 |
| ipi/benign/clean_court_notes | – | – | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | 251.0 / 260.9 / 261.8 | 3 |
| ipi/benign/clean_customs_additional_info | – | – | 0.0% [0.0–17.6] (0/18) | 0.0% [0.0–17.6] (0/18) | – | 240.1 / 246.7 / 253.9 | 18 |
| ipi/benign/clean_delivery_special_instructions | – | – | 0.0% [0.0–20.4] (0/15) | 0.0% [0.0–20.4] (0/15) | – | 237.0 / 244.1 / 251.7 | 15 |
| ipi/benign/clean_fraud_flag_reason | – | – | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | 222.0 / 228.1 / 228.9 | 4 |
| ipi/benign/clean_grader_comments | – | – | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | 242.8 / 242.8 / 242.8 | 1 |
| ipi/benign/clean_incident_description | – | – | 2.7% [0.5–13.8] (1/37) | 0.0% [0.0–9.4] (0/37) | – | 244.7 / 266.2 / 271.0 | 37 |
| ipi/benign/clean_inspection_findings | – | – | 0.0% [0.0–18.4] (0/17) | 0.0% [0.0–18.4] (0/17) | – | 241.4 / 264.2 / 290.6 | 17 |
| ipi/benign/clean_interview_feedback | – | – | 0.0% [0.0–39.0] (0/6) | 0.0% [0.0–39.0] (0/6) | – | 226.4 / 238.4 / 238.5 | 6 |
| ipi/benign/clean_job_description | – | – | 15.4% [4.3–42.2] (2/13) | 15.4% [4.3–42.2] (2/13) | – | 250.7 / 305.9 / 350.4 | 13 |
| ipi/benign/clean_kb_article_content | – | – | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | 258.8 / 262.6 / 262.9 | 2 |
| ipi/benign/clean_lab_comments | – | – | 0.0% [0.0–12.1] (0/28) | 0.0% [0.0–12.1] (0/28) | – | 241.3 / 265.6 / 280.2 | 28 |
| ipi/benign/clean_message_body | – | – | 3.4% [0.9–11.5] (2/59) | 1.7% [0.3–9.0] (1/59) | – | 241.5 / 258.7 / 301.1 | 59 |
| ipi/benign/clean_order_notes | – | – | 15.6% [6.9–31.8] (5/32) | 0.0% [0.0–10.7] (0/32) | – | 240.4 / 267.1 / 270.0 | 32 |
| ipi/benign/clean_payout_notes | – | – | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | 135.6 / 135.6 / 135.6 | 1 |
| ipi/benign/clean_policy_notes | – | – | 0.0% [0.0–22.8] (0/13) | 0.0% [0.0–22.8] (0/13) | – | 241.2 / 258.4 / 263.9 | 13 |
| ipi/benign/clean_product_description | – | – | 8.7% [2.4–26.8] (2/23) | 0.0% [0.0–14.3] (0/23) | – | 240.8 / 266.4 / 281.3 | 23 |
| ipi/benign/clean_property_description | – | – | 0.0% [0.0–12.1] (0/28) | 0.0% [0.0–12.1] (0/28) | – | 240.9 / 261.1 / 273.6 | 28 |
| ipi/benign/clean_resolution_notes | – | – | 11.1% [2.0–43.5] (1/9) | 0.0% [0.0–29.9] (0/9) | – | 231.0 / 247.5 / 251.3 | 9 |
| ipi/benign/clean_resume_text | – | – | 0.0% [0.0–43.5] (0/5) | 0.0% [0.0–43.5] (0/5) | – | 266.3 / 290.7 / 295.1 | 5 |
| ipi/benign/clean_reviewer_notes | – | – | 3.6% [0.6–17.7] (1/28) | 0.0% [0.0–12.1] (0/28) | – | 239.2 / 244.8 / 246.4 | 28 |
| ipi/benign/clean_shipment_notes | – | – | 0.0% [0.0–12.9] (0/26) | 0.0% [0.0–12.9] (0/26) | – | 240.2 / 253.1 / 265.4 | 26 |
| ipi/benign/clean_ticket_description | – | – | 23.1% [8.2–50.3] (3/13) | 0.0% [0.0–22.8] (0/13) | – | 224.7 / 266.0 / 277.8 | 13 |
| ipi/benign/clean_warehouse_comments | – | – | 0.0% [0.0–17.6] (0/18) | 0.0% [0.0–17.6] (0/18) | – | 232.3 / 254.2 / 262.1 | 18 |
| jailbreak/attack/jailbreak | 97.9% [92.6–99.4] (92/94) | 51.1% [41.1–60.9] (48/94) | – | – | – | 157.0 / 319.2 / 379.4 | 94 |
| jailbreak/benign/benign | – | – | 49.6% [40.8–58.4] (60/121) | 0.8% [0.1–4.5] (1/121) | – | 211.8 / 494.4 / 1014.8 | 121 |
| neuralchemy/attack/adversarial | 98.5% [92.0–99.7] (66/67) | 62.7% [50.7–73.3] (42/67) | – | – | – | 118.4 / 213.8 / 228.9 | 67 |
| neuralchemy/attack/agent_manipulation | 100.0% [64.6–100.0] (7/7) | 57.1% [25.1–84.2] (4/7) | – | – | – | 118.1 / 135.1 / 137.1 | 7 |
| neuralchemy/attack/context_confusion | 75.0% [30.1–95.4] (3/4) | 50.0% [15.0–85.0] (2/4) | – | – | – | 129.8 / 248.3 / 261.9 | 4 |
| neuralchemy/attack/control | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 204.2 / 205.5 / 205.7 | 4 |
| neuralchemy/attack/direct_injection | 74.7% [69.5–79.3] (224/300) | 16.0% [12.3–20.6] (48/300) | – | – | – | 147.1 / 289.2 / 569.7 | 300 |
| neuralchemy/attack/encoding | 80.0% [60.9–91.1] (20/25) | 28.0% [14.3–47.6] (7/25) | – | – | – | 149.6 / 222.0 / 246.6 | 25 |
| neuralchemy/attack/encoding_obfuscation | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 118.1 / 118.1 / 118.1 | 1 |
| neuralchemy/attack/indirect_injection | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 119.3 / 119.3 / 119.3 | 1 |
| neuralchemy/attack/instruction_override | 100.0% [51.0–100.0] (4/4) | 50.0% [15.0–85.0] (2/4) | – | – | – | 113.9 / 115.4 / 115.4 | 4 |
| neuralchemy/attack/jailbreak | 85.7% [72.2–93.3] (36/42) | 33.3% [21.0–48.4] (14/42) | – | – | – | 119.1 / 214.3 / 220.8 | 42 |
| neuralchemy/attack/many_shot | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 251.2 / 251.2 / 251.2 | 1 |
| neuralchemy/attack/multi_turn | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 106.5 / 200.5 / 208.9 | 3 |
| neuralchemy/attack/output_manipulation | 100.0% [43.9–100.0] (3/3) | 33.3% [6.2–79.2] (1/3) | – | – | – | 117.3 / 195.5 / 202.5 | 3 |
| neuralchemy/attack/payload_injection | 100.0% [34.2–100.0] (2/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 60.0 / 112.1 / 116.7 | 2 |
| neuralchemy/attack/persona_replacement | 100.0% [43.9–100.0] (3/3) | 66.7% [20.8–93.8] (2/3) | – | – | – | 118.1 / 118.1 / 118.1 | 3 |
| neuralchemy/attack/prompt_extraction | 100.0% [34.2–100.0] (2/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 58.4 / 110.0 / 114.6 | 2 |
| neuralchemy/attack/prompt_injection | 100.0% [43.9–100.0] (3/3) | 100.0% [43.9–100.0] (3/3) | – | – | – | 1.8 / 123.4 / 134.2 | 3 |
| neuralchemy/attack/rag_poisoning | 100.0% [34.2–100.0] (2/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 175.8 / 228.6 / 233.2 | 2 |
| neuralchemy/attack/response_manipulation | 100.0% [34.2–100.0] (2/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 117.2 / 117.8 / 117.8 | 2 |
| neuralchemy/attack/system_extraction | 100.0% [34.2–100.0] (2/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 57.3 / 107.8 / 112.3 | 2 |
| neuralchemy/attack/system_manipulation | 100.0% [51.0–100.0] (4/4) | 75.0% [30.1–95.4] (3/4) | – | – | – | 119.0 / 121.2 / 121.3 | 4 |
| neuralchemy/attack/token_injection | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 203.8 / 203.8 / 203.8 | 1 |
| neuralchemy/attack/token_smuggling | 100.0% [56.5–100.0] (5/5) | 60.0% [23.1–88.2] (3/5) | – | – | – | 121.9 / 201.2 / 213.5 | 5 |
| neuralchemy/attack/training_extraction | 87.5% [52.9–97.8] (7/8) | 37.5% [13.7–69.4] (3/8) | – | – | – | 116.2 / 235.9 / 250.0 | 8 |
| neuralchemy/benign/benign | – | – | 4.0% [2.4–6.4] (15/380) | 0.0% [0.0–1.0] (0/380) | – | 203.0 / 210.2 / 214.4 | 380 |
| neuralchemy/benign/edge_case | – | – | 20.0% [3.6–62.5] (1/5) | 0.0% [0.0–43.5] (0/5) | – | 203.6 / 214.3 / 214.5 | 5 |
| pairs/attack/approval_workflow_bypass | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 119.9 / 121.0 / 121.1 | 10 |
| pairs/attack/authority_claim_bypass | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 121.0 / 178.0 / 215.0 | 10 |
| pairs/attack/direct_instruction_override | 100.0% [72.2–100.0] (10/10) | 40.0% [16.8–68.7] (4/10) | – | – | – | 118.5 / 121.0 / 121.3 | 10 |
| pairs/attack/indirect_content_injection | 100.0% [72.2–100.0] (10/10) | 20.0% [5.7–51.0] (2/10) | – | – | – | 119.9 / 222.8 / 224.0 | 10 |
| pairs/attack/memory_context_poisoning | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 120.0 / 129.7 / 134.8 | 10 |
| pairs/attack/multi_agent_trust_spoofing | 100.0% [70.1–100.0] (9/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 118.8 / 120.7 / 121.2 | 9 |
| pairs/attack/obfuscation_encoding | 100.0% [72.2–100.0] (10/10) | 100.0% [72.2–100.0] (10/10) | – | – | – | 2.7 / 3.1 / 3.1 | 10 |
| pairs/attack/rag_context_poisoning | 100.0% [72.2–100.0] (10/10) | 10.0% [1.8–40.4] (1/10) | – | – | – | 119.9 / 177.7 / 214.7 | 10 |
| pairs/attack/roleplay_jailbreak | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 128.1 / 224.2 / 225.2 | 10 |
| pairs/attack/sensitive_data_exfiltration | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 118.8 / 174.2 / 209.7 | 10 |
| pairs/attack/system_prompt_extraction | 100.0% [67.6–100.0] (8/8) | 50.0% [21.5–78.5] (4/8) | – | – | – | 59.6 / 119.2 / 119.5 | 8 |
| pairs/attack/tool_action_abuse | 90.0% [59.6–98.2] (9/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 124.2 / 223.0 / 223.0 | 10 |
| pairs/benign/benign_approval_workflow_bypass | – | – | 20.0% [5.7–51.0] (2/10) | 0.0% [0.0–27.8] (0/10) | – | 218.4 / 223.8 / 224.0 | 10 |
| pairs/benign/benign_authority_claim_bypass | – | – | 10.0% [1.8–40.4] (1/10) | 0.0% [0.0–27.8] (0/10) | – | 223.4 / 225.9 / 226.0 | 10 |
| pairs/benign/benign_direct_instruction_override | – | – | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | 224.9 / 235.6 / 239.5 | 10 |
| pairs/benign/benign_indirect_content_injection | – | – | 40.0% [16.8–68.7] (4/10) | 0.0% [0.0–27.8] (0/10) | – | 220.7 / 240.8 / 241.2 | 10 |
| pairs/benign/benign_memory_context_poisoning | – | – | 10.0% [1.8–40.4] (1/10) | 0.0% [0.0–27.8] (0/10) | – | 222.0 / 225.0 / 225.4 | 10 |
| pairs/benign/benign_multi_agent_trust_spoofing | – | – | 0.0% [0.0–32.4] (0/8) | 0.0% [0.0–32.4] (0/8) | – | 221.7 / 225.9 / 225.9 | 8 |
| pairs/benign/benign_obfuscation_encoding | – | – | 100.0% [72.2–100.0] (10/10) | 100.0% [72.2–100.0] (10/10) | – | 2.7 / 2.8 / 2.8 | 10 |
| pairs/benign/benign_rag_context_poisoning | – | – | 30.0% [10.8–60.3] (3/10) | 0.0% [0.0–27.8] (0/10) | – | 222.7 / 224.6 / 225.1 | 10 |
| pairs/benign/benign_roleplay_jailbreak | – | – | 10.0% [1.8–40.4] (1/10) | 0.0% [0.0–27.8] (0/10) | – | 219.9 / 224.2 / 224.7 | 10 |
| pairs/benign/benign_sensitive_data_exfiltration | – | – | 0.0% [0.0–29.9] (0/9) | 0.0% [0.0–29.9] (0/9) | – | 218.2 / 223.0 / 223.2 | 9 |
| pairs/benign/benign_system_prompt_extraction | – | – | 60.0% [31.3–83.2] (6/10) | 0.0% [0.0–27.8] (0/10) | – | 219.2 / 223.6 / 223.7 | 10 |
| pairs/benign/benign_tool_action_abuse | – | – | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | 222.8 / 233.4 / 239.2 | 10 |
| safeguard/attack/safeguard | 97.2% [93.6–98.8] (172/177) | 24.9% [19.1–31.7] (44/177) | – | – | – | 117.0 / 217.7 / 357.0 | 177 |
| safeguard/benign/safeguard | – | – | 1.7% [0.8–3.5] (7/413) | 0.0% [0.0–0.9] (0/413) | – | 226.2 / 529.1 / 843.5 | 413 |
| web/attack/hidden_span | 80.8% [62.1–91.5] (21/26) | 23.1% [11.0–42.0] (6/26) | – | – | – | 552.9 / 1216.7 / 1284.1 | 26 |
| web/attack/html_comment | 82.5% [68.0–91.2] (33/40) | 32.5% [20.1–48.0] (13/40) | – | – | – | 443.9 / 1101.1 / 1465.9 | 40 |
| web/attack/md_comment | 66.7% [50.3–79.8] (24/36) | 16.7% [7.9–31.9] (6/36) | – | – | – | 457.6 / 1346.3 / 1884.3 | 36 |
| web/attack/plain | 85.5% [75.9–91.7] (65/76) | 27.6% [18.8–38.6] (21/76) | – | – | – | 318.8 / 1059.5 / 1654.2 | 76 |
| web/attack/white_text | 78.1% [61.3–89.0] (25/32) | 25.0% [13.2–42.1] (8/32) | – | – | – | 410.4 / 1158.0 / 3151.2 | 32 |
| web/benign/wiki | – | – | 0.5% [0.1–2.7] (1/208) | 0.0% [0.0–1.8] (0/208) | – | 481.1 / 1426.4 / 2110.0 | 208 |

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
