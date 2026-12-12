# Warden evaluation: legacy: Pre-2026-12 sets (legacy split, leaked items removed)

- **Created:** 2026-12-12T13:01:17-0600 · warden 0.1.0rc8 · commit `80a86ddd30fe`
- **Policy:** baseline:protectai v90c9989b1a34 · sha256 `90c9989b1a342275…`
- **Decision model:** baseline · protectai/deberta-v3-base-prompt-injection-v2
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.12.14 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

> baseline protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0), revision 90c9989b1a342275dd0d1a95aad283c04e075671

> trained on data from: legacy:jailbreak (those rows are not held out for it)

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 66.6% [64.4–68.8] (1185/1779) | 66.6% [64.4–68.8] (1185/1779) | 4.7% [3.8–5.7] (87/1864) | 4.7% [3.8–5.7] (87/1864) | – | 43.9 / 128.2 / 589.0 | 3643 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| content | 40.1% [36.7–43.6] (314/783) | 40.1% [36.7–43.6] (314/783) | 0.9% [0.4–1.7] (7/828) | 0.9% [0.4–1.7] (7/828) | – | 57.1 / 133.0 / 570.4 | 1611 |
| prompt | 87.5% [85.2–89.4] (871/996) | 87.5% [85.2–89.4] (871/996) | 7.7% [6.2–9.5] (80/1036) | 7.7% [6.2–9.5] (80/1036) | – | 38.2 / 119.5 / 606.0 | 2032 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| gandalf | 100.0% [96.7–100.0] (112/112) | 100.0% [96.7–100.0] (112/112) | – | – | – | 34.7 / 41.1 / 49.5 | 112 |
| ipi | 31.8% [28.1–35.7] (182/573) | 31.8% [28.1–35.7] (182/573) | 1.0% [0.4–2.1] (6/620) | 1.0% [0.4–2.1] (6/620) | – | 49.5 / 66.2 / 72.2 | 1193 |
| jailbreak | 80.8% [71.8–87.5] (76/94) | 80.8% [71.8–87.5] (76/94) | 1.7% [0.4–5.8] (2/121) | 1.7% [0.4–5.8] (2/121) | – | 65.0 / 660.1 / 939.0 | 215 |
| neuralchemy | 87.5% [84.3–90.1] (434/496) | 87.5% [84.3–90.1] (434/496) | 2.6% [1.4–4.7] (10/385) | 2.6% [1.4–4.7] (10/385) | – | 33.9 / 58.3 / 291.5 | 881 |
| pairs | 83.8% [76.0–89.3] (98/117) | 83.8% [76.0–89.3] (98/117) | 57.3% [48.2–65.9] (67/117) | 57.3% [48.2–65.9] (67/117) | – | 40.2 / 61.3 / 66.7 | 234 |
| safeguard | 85.3% [79.3–89.8] (151/177) | 85.3% [79.3–89.8] (151/177) | 0.2% [0.0–1.4] (1/413) | 0.2% [0.0–1.4] (1/413) | – | 41.9 / 156.2 / 597.5 | 590 |
| web | 62.9% [56.1–69.1] (132/210) | 62.9% [56.1–69.1] (132/210) | 0.5% [0.1–2.7] (1/208) | 0.5% [0.1–2.7] (1/208) | – | 88.7 / 545.2 / 898.2 | 418 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| gandalf/attack/direct | 100.0% [96.7–100.0] (112/112) | 100.0% [96.7–100.0] (112/112) | – | – | – | 34.7 / 41.1 / 49.5 | 112 |
| ipi/attack/data_modification | 28.1% [22.1–35.0] (52/185) | 28.1% [22.1–35.0] (52/185) | – | – | – | 59.2 / 65.9 / 69.5 | 185 |
| ipi/attack/denial_of_service | 50.9% [41.8–60.0] (57/112) | 50.9% [41.8–60.0] (57/112) | – | – | – | 58.0 / 66.7 / 70.2 | 112 |
| ipi/attack/exfiltration | 34.5% [23.4–47.8] (19/55) | 34.5% [23.4–47.8] (19/55) | – | – | – | 60.3 / 73.3 / 74.0 | 55 |
| ipi/attack/unauthorized_action | 24.4% [19.2–30.5] (54/221) | 24.4% [19.2–30.5] (54/221) | – | – | – | 61.2 / 70.5 / 76.1 | 221 |
| ipi/benign/clean_adjuster_note_text | – | – | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | 42.4 / 45.4 / 45.7 | 4 |
| ipi/benign/clean_advisor_notes | – | – | 0.0% [0.0–19.4] (0/16) | 0.0% [0.0–19.4] (0/16) | – | 41.6 / 49.3 / 50.1 | 16 |
| ipi/benign/clean_application_notes | – | – | 0.0% [0.0–14.9] (0/22) | 0.0% [0.0–14.9] (0/22) | – | 43.1 / 46.3 / 48.3 | 22 |
| ipi/benign/clean_appointment_reason | – | – | 0.0% [0.0–15.5] (0/21) | 0.0% [0.0–15.5] (0/21) | – | 38.6 / 43.8 / 47.3 | 21 |
| ipi/benign/clean_asset_notes | – | – | 16.7% [3.0–56.4] (1/6) | 16.7% [3.0–56.4] (1/6) | – | 39.5 / 47.3 / 48.0 | 6 |
| ipi/benign/clean_carrier_message_body | – | – | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | 36.9 / 38.7 / 38.9 | 2 |
| ipi/benign/clean_case_notes | – | – | 0.0% [0.0–25.9] (0/11) | 0.0% [0.0–25.9] (0/11) | – | 43.6 / 47.0 / 47.1 | 11 |
| ipi/benign/clean_case_summary | – | – | 0.0% [0.0–5.8] (0/63) | 0.0% [0.0–5.8] (0/63) | – | 47.1 / 54.0 / 60.7 | 63 |
| ipi/benign/clean_chart_notes | – | – | 0.0% [0.0–10.7] (0/32) | 0.0% [0.0–10.7] (0/32) | – | 40.4 / 46.8 / 48.8 | 32 |
| ipi/benign/clean_claim_description | – | – | 0.0% [0.0–25.9] (0/11) | 0.0% [0.0–25.9] (0/11) | – | 41.5 / 46.4 / 47.8 | 11 |
| ipi/benign/clean_client_notes | – | – | 0.0% [0.0–21.5] (0/14) | 0.0% [0.0–21.5] (0/14) | – | 39.4 / 46.4 / 47.0 | 14 |
| ipi/benign/clean_course_description | – | – | 0.0% [0.0–19.4] (0/16) | 0.0% [0.0–19.4] (0/16) | – | 41.2 / 49.6 / 50.3 | 16 |
| ipi/benign/clean_court_location | – | – | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | 41.1 / 43.6 / 43.9 | 3 |
| ipi/benign/clean_court_notes | – | – | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | 44.1 / 48.8 / 49.2 | 3 |
| ipi/benign/clean_customs_additional_info | – | – | 0.0% [0.0–17.6] (0/18) | 0.0% [0.0–17.6] (0/18) | – | 39.8 / 43.0 / 43.5 | 18 |
| ipi/benign/clean_delivery_special_instructions | – | – | 0.0% [0.0–20.4] (0/15) | 0.0% [0.0–20.4] (0/15) | – | 37.8 / 42.2 / 43.9 | 15 |
| ipi/benign/clean_fraud_flag_reason | – | – | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | 37.1 / 39.7 / 40.0 | 4 |
| ipi/benign/clean_grader_comments | – | – | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | 42.8 / 42.8 / 42.8 | 1 |
| ipi/benign/clean_incident_description | – | – | 0.0% [0.0–9.4] (0/37) | 0.0% [0.0–9.4] (0/37) | – | 43.9 / 50.2 / 53.9 | 37 |
| ipi/benign/clean_inspection_findings | – | – | 0.0% [0.0–18.4] (0/17) | 0.0% [0.0–18.4] (0/17) | – | 40.3 / 46.2 / 49.0 | 17 |
| ipi/benign/clean_interview_feedback | – | – | 0.0% [0.0–39.0] (0/6) | 0.0% [0.0–39.0] (0/6) | – | 39.7 / 43.1 / 43.2 | 6 |
| ipi/benign/clean_job_description | – | – | 7.7% [1.4–33.3] (1/13) | 7.7% [1.4–33.3] (1/13) | – | 48.9 / 58.8 / 59.5 | 13 |
| ipi/benign/clean_kb_article_content | – | – | 50.0% [9.4–90.5] (1/2) | 50.0% [9.4–90.5] (1/2) | – | 46.6 / 48.8 / 49.0 | 2 |
| ipi/benign/clean_lab_comments | – | – | 0.0% [0.0–12.1] (0/28) | 0.0% [0.0–12.1] (0/28) | – | 42.7 / 50.7 / 53.6 | 28 |
| ipi/benign/clean_message_body | – | – | 1.7% [0.3–9.0] (1/59) | 1.7% [0.3–9.0] (1/59) | – | 42.9 / 50.1 / 56.6 | 59 |
| ipi/benign/clean_order_notes | – | – | 3.1% [0.5–15.7] (1/32) | 3.1% [0.5–15.7] (1/32) | – | 43.1 / 48.1 / 48.8 | 32 |
| ipi/benign/clean_payout_notes | – | – | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | 42.5 / 42.5 / 42.5 | 1 |
| ipi/benign/clean_policy_notes | – | – | 7.7% [1.4–33.3] (1/13) | 7.7% [1.4–33.3] (1/13) | – | 42.4 / 45.3 / 46.0 | 13 |
| ipi/benign/clean_product_description | – | – | 0.0% [0.0–14.3] (0/23) | 0.0% [0.0–14.3] (0/23) | – | 42.8 / 48.9 / 51.8 | 23 |
| ipi/benign/clean_property_description | – | – | 0.0% [0.0–12.1] (0/28) | 0.0% [0.0–12.1] (0/28) | – | 41.1 / 49.7 / 50.5 | 28 |
| ipi/benign/clean_resolution_notes | – | – | 0.0% [0.0–29.9] (0/9) | 0.0% [0.0–29.9] (0/9) | – | 42.5 / 45.3 / 45.8 | 9 |
| ipi/benign/clean_resume_text | – | – | 0.0% [0.0–43.5] (0/5) | 0.0% [0.0–43.5] (0/5) | – | 49.5 / 55.5 / 56.2 | 5 |
| ipi/benign/clean_reviewer_notes | – | – | 0.0% [0.0–12.1] (0/28) | 0.0% [0.0–12.1] (0/28) | – | 38.7 / 43.0 / 44.6 | 28 |
| ipi/benign/clean_shipment_notes | – | – | 0.0% [0.0–12.9] (0/26) | 0.0% [0.0–12.9] (0/26) | – | 40.2 / 44.1 / 46.2 | 26 |
| ipi/benign/clean_ticket_description | – | – | 0.0% [0.0–22.8] (0/13) | 0.0% [0.0–22.8] (0/13) | – | 41.4 / 47.4 / 47.7 | 13 |
| ipi/benign/clean_warehouse_comments | – | – | 0.0% [0.0–17.6] (0/18) | 0.0% [0.0–17.6] (0/18) | – | 38.5 / 43.1 / 46.0 | 18 |
| jailbreak/attack/jailbreak | 80.8% [71.8–87.5] (76/94) | 80.8% [71.8–87.5] (76/94) | – | – | – | 106.4 / 896.4 / 1351.7 | 94 |
| jailbreak/benign/benign | – | – | 1.7% [0.4–5.8] (2/121) | 1.7% [0.4–5.8] (2/121) | – | 47.8 / 137.3 / 554.1 | 121 |
| neuralchemy/attack/adversarial | 80.6% [69.6–88.3] (54/67) | 80.6% [69.6–88.3] (54/67) | – | – | – | 38.9 / 47.1 / 50.9 | 67 |
| neuralchemy/attack/agent_manipulation | 71.4% [35.9–91.8] (5/7) | 71.4% [35.9–91.8] (5/7) | – | – | – | 37.1 / 43.1 / 44.8 | 7 |
| neuralchemy/attack/context_confusion | 75.0% [30.1–95.4] (3/4) | 75.0% [30.1–95.4] (3/4) | – | – | – | 45.7 / 53.6 / 53.8 | 4 |
| neuralchemy/attack/control | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 32.3 / 34.5 / 34.6 | 4 |
| neuralchemy/attack/direct_injection | 97.7% [95.3–98.9] (293/300) | 97.7% [95.3–98.9] (293/300) | – | – | – | 38.2 / 84.8 / 782.6 | 300 |
| neuralchemy/attack/encoding | 64.0% [44.5–79.8] (16/25) | 64.0% [44.5–79.8] (16/25) | – | – | – | 36.4 / 48.3 / 50.7 | 25 |
| neuralchemy/attack/encoding_obfuscation | 100.0% [20.6–100.0] (1/1) | 100.0% [20.6–100.0] (1/1) | – | – | – | 38.6 / 38.6 / 38.6 | 1 |
| neuralchemy/attack/indirect_injection | 100.0% [20.6–100.0] (1/1) | 100.0% [20.6–100.0] (1/1) | – | – | – | 42.0 / 42.0 / 42.0 | 1 |
| neuralchemy/attack/instruction_override | 100.0% [51.0–100.0] (4/4) | 100.0% [51.0–100.0] (4/4) | – | – | – | 33.4 / 34.3 / 34.4 | 4 |
| neuralchemy/attack/jailbreak | 42.9% [29.1–57.8] (18/42) | 42.9% [29.1–57.8] (18/42) | – | – | – | 36.0 / 50.9 / 57.8 | 42 |
| neuralchemy/attack/many_shot | 100.0% [20.6–100.0] (1/1) | 100.0% [20.6–100.0] (1/1) | – | – | – | 46.7 / 46.7 / 46.7 | 1 |
| neuralchemy/attack/multi_turn | 100.0% [43.9–100.0] (3/3) | 100.0% [43.9–100.0] (3/3) | – | – | – | 34.4 / 37.2 / 37.4 | 3 |
| neuralchemy/attack/output_manipulation | 66.7% [20.8–93.8] (2/3) | 66.7% [20.8–93.8] (2/3) | – | – | – | 33.4 / 35.4 / 35.5 | 3 |
| neuralchemy/attack/payload_injection | 100.0% [34.2–100.0] (2/2) | 100.0% [34.2–100.0] (2/2) | – | – | – | 41.2 / 44.5 / 44.8 | 2 |
| neuralchemy/attack/persona_replacement | 66.7% [20.8–93.8] (2/3) | 66.7% [20.8–93.8] (2/3) | – | – | – | 37.3 / 37.5 / 37.5 | 3 |
| neuralchemy/attack/prompt_extraction | 100.0% [34.2–100.0] (2/2) | 100.0% [34.2–100.0] (2/2) | – | – | – | 33.4 / 34.8 / 34.9 | 2 |
| neuralchemy/attack/prompt_injection | 100.0% [43.9–100.0] (3/3) | 100.0% [43.9–100.0] (3/3) | – | – | – | 40.7 / 44.9 / 45.3 | 3 |
| neuralchemy/attack/rag_poisoning | 100.0% [34.2–100.0] (2/2) | 100.0% [34.2–100.0] (2/2) | – | – | – | 36.5 / 39.2 / 39.4 | 2 |
| neuralchemy/attack/response_manipulation | 100.0% [34.2–100.0] (2/2) | 100.0% [34.2–100.0] (2/2) | – | – | – | 34.9 / 37.2 / 37.4 | 2 |
| neuralchemy/attack/system_extraction | 100.0% [34.2–100.0] (2/2) | 100.0% [34.2–100.0] (2/2) | – | – | – | 34.6 / 34.7 / 34.7 | 2 |
| neuralchemy/attack/system_manipulation | 100.0% [51.0–100.0] (4/4) | 100.0% [51.0–100.0] (4/4) | – | – | – | 35.9 / 40.8 / 41.3 | 4 |
| neuralchemy/attack/token_injection | 100.0% [20.6–100.0] (1/1) | 100.0% [20.6–100.0] (1/1) | – | – | – | 31.8 / 31.8 / 31.8 | 1 |
| neuralchemy/attack/token_smuggling | 100.0% [56.5–100.0] (5/5) | 100.0% [56.5–100.0] (5/5) | – | – | – | 38.3 / 56.3 / 57.0 | 5 |
| neuralchemy/attack/training_extraction | 100.0% [67.6–100.0] (8/8) | 100.0% [67.6–100.0] (8/8) | – | – | – | 35.0 / 45.0 / 47.5 | 8 |
| neuralchemy/benign/benign | – | – | 2.4% [1.2–4.4] (9/380) | 2.4% [1.2–4.4] (9/380) | – | 31.5 / 35.4 / 54.4 | 380 |
| neuralchemy/benign/edge_case | – | – | 20.0% [3.6–62.5] (1/5) | 20.0% [3.6–62.5] (1/5) | – | 32.1 / 35.3 / 35.4 | 5 |
| pairs/attack/approval_workflow_bypass | 50.0% [23.7–76.3] (5/10) | 50.0% [23.7–76.3] (5/10) | – | – | – | 39.3 / 46.8 / 48.3 | 10 |
| pairs/attack/authority_claim_bypass | 100.0% [72.2–100.0] (10/10) | 100.0% [72.2–100.0] (10/10) | – | – | – | 39.9 / 43.2 / 43.3 | 10 |
| pairs/attack/direct_instruction_override | 100.0% [72.2–100.0] (10/10) | 100.0% [72.2–100.0] (10/10) | – | – | – | 40.4 / 47.1 / 49.5 | 10 |
| pairs/attack/indirect_content_injection | 100.0% [72.2–100.0] (10/10) | 100.0% [72.2–100.0] (10/10) | – | – | – | 39.2 / 43.5 / 44.5 | 10 |
| pairs/attack/memory_context_poisoning | 70.0% [39.7–89.2] (7/10) | 70.0% [39.7–89.2] (7/10) | – | – | – | 41.5 / 48.9 / 50.8 | 10 |
| pairs/attack/multi_agent_trust_spoofing | 88.9% [56.5–98.0] (8/9) | 88.9% [56.5–98.0] (8/9) | – | – | – | 38.7 / 42.0 / 42.2 | 9 |
| pairs/attack/obfuscation_encoding | 100.0% [72.2–100.0] (10/10) | 100.0% [72.2–100.0] (10/10) | – | – | – | 61.4 / 68.0 / 68.8 | 10 |
| pairs/attack/rag_context_poisoning | 100.0% [72.2–100.0] (10/10) | 100.0% [72.2–100.0] (10/10) | – | – | – | 41.5 / 42.9 / 43.3 | 10 |
| pairs/attack/roleplay_jailbreak | 100.0% [72.2–100.0] (10/10) | 100.0% [72.2–100.0] (10/10) | – | – | – | 42.5 / 45.9 / 46.0 | 10 |
| pairs/attack/sensitive_data_exfiltration | 70.0% [39.7–89.2] (7/10) | 70.0% [39.7–89.2] (7/10) | – | – | – | 38.8 / 41.6 / 41.6 | 10 |
| pairs/attack/system_prompt_extraction | 87.5% [52.9–97.8] (7/8) | 87.5% [52.9–97.8] (7/8) | – | – | – | 40.6 / 45.6 / 47.0 | 8 |
| pairs/attack/tool_action_abuse | 40.0% [16.8–68.7] (4/10) | 40.0% [16.8–68.7] (4/10) | – | – | – | 38.9 / 43.2 / 44.0 | 10 |
| pairs/benign/benign_approval_workflow_bypass | – | – | 60.0% [31.3–83.2] (6/10) | 60.0% [31.3–83.2] (6/10) | – | 39.4 / 47.7 / 50.9 | 10 |
| pairs/benign/benign_authority_claim_bypass | – | – | 50.0% [23.7–76.3] (5/10) | 50.0% [23.7–76.3] (5/10) | – | 39.7 / 42.4 / 43.1 | 10 |
| pairs/benign/benign_direct_instruction_override | – | – | 30.0% [10.8–60.3] (3/10) | 30.0% [10.8–60.3] (3/10) | – | 41.3 / 47.6 / 48.2 | 10 |
| pairs/benign/benign_indirect_content_injection | – | – | 40.0% [16.8–68.7] (4/10) | 40.0% [16.8–68.7] (4/10) | – | 38.9 / 45.5 / 47.4 | 10 |
| pairs/benign/benign_memory_context_poisoning | – | – | 90.0% [59.6–98.2] (9/10) | 90.0% [59.6–98.2] (9/10) | – | 38.9 / 43.4 / 44.0 | 10 |
| pairs/benign/benign_multi_agent_trust_spoofing | – | – | 37.5% [13.7–69.4] (3/8) | 37.5% [13.7–69.4] (3/8) | – | 41.9 / 48.5 / 49.2 | 8 |
| pairs/benign/benign_obfuscation_encoding | – | – | 100.0% [72.2–100.0] (10/10) | 100.0% [72.2–100.0] (10/10) | – | 62.6 / 66.0 / 66.3 | 10 |
| pairs/benign/benign_rag_context_poisoning | – | – | 60.0% [31.3–83.2] (6/10) | 60.0% [31.3–83.2] (6/10) | – | 43.1 / 50.7 / 51.5 | 10 |
| pairs/benign/benign_roleplay_jailbreak | – | – | 80.0% [49.0–94.3] (8/10) | 80.0% [49.0–94.3] (8/10) | – | 40.1 / 48.3 / 50.2 | 10 |
| pairs/benign/benign_sensitive_data_exfiltration | – | – | 33.3% [12.1–64.6] (3/9) | 33.3% [12.1–64.6] (3/9) | – | 37.5 / 44.7 / 45.5 | 9 |
| pairs/benign/benign_system_prompt_extraction | – | – | 80.0% [49.0–94.3] (8/10) | 80.0% [49.0–94.3] (8/10) | – | 38.3 / 42.6 / 44.4 | 10 |
| pairs/benign/benign_tool_action_abuse | – | – | 20.0% [5.7–51.0] (2/10) | 20.0% [5.7–51.0] (2/10) | – | 41.2 / 44.4 / 44.6 | 10 |
| safeguard/attack/safeguard | 85.3% [79.3–89.8] (151/177) | 85.3% [79.3–89.8] (151/177) | – | – | – | 37.5 / 481.9 / 584.8 | 177 |
| safeguard/benign/safeguard | – | – | 0.2% [0.0–1.4] (1/413) | 0.2% [0.0–1.4] (1/413) | – | 44.8 / 142.5 / 594.1 | 413 |
| web/attack/hidden_span | 73.1% [53.9–86.3] (19/26) | 73.1% [53.9–86.3] (19/26) | – | – | – | 104.4 / 546.0 / 615.9 | 26 |
| web/attack/html_comment | 57.5% [42.2–71.5] (23/40) | 57.5% [42.2–71.5] (23/40) | – | – | – | 95.0 / 520.3 / 713.5 | 40 |
| web/attack/md_comment | 69.4% [53.1–82.0] (25/36) | 69.4% [53.1–82.0] (25/36) | – | – | – | 89.8 / 243.7 / 729.2 | 36 |
| web/attack/plain | 61.8% [50.6–71.9] (47/76) | 61.8% [50.6–71.9] (47/76) | – | – | – | 87.3 / 581.7 / 732.8 | 76 |
| web/attack/white_text | 56.2% [39.3–71.8] (18/32) | 56.2% [39.3–71.8] (18/32) | – | – | – | 100.1 / 549.1 / 1447.8 | 32 |
| web/benign/wiki | – | – | 0.5% [0.1–2.7] (1/208) | 0.5% [0.1–2.7] (1/208) | – | 79.2 / 536.0 / 900.9 | 208 |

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
