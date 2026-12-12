# Warden evaluation: legacy: Pre-2026-12 sets (legacy split, leaked items removed)

- **Created:** 2026-12-12T14:45:31-0600 · warden 0.1.0rc9 · commit `b013da39d438` (dirty)
- **Policy:** default v6 · sha256 `5fd1474c619cd9b1…`
- **Decision model:** rules only · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 49.0% [46.7–51.3] (872/1779) | 14.8% [13.3–16.6] (264/1779) | 0.8% [0.5–1.3] (15/1864) | 0.5% [0.3–1.0] (10/1864) | – | 0.3 / 2.0 / 6.0 | 3643 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| content | 68.7% [65.4–71.9] (538/783) | 5.0% [3.7–6.7] (39/783) | 0.5% [0.2–1.2] (4/828) | 0.0% [0.0–0.5] (0/828) | – | 0.6 / 2.1 / 4.9 | 1611 |
| prompt | 33.5% [30.7–36.5] (334/996) | 22.6% [20.1–25.3] (225/996) | 1.1% [0.6–1.9] (11/1036) | 1.0% [0.5–1.8] (10/1036) | – | 0.3 / 1.7 / 7.1 | 2032 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| gandalf | 60.7% [51.5–69.3] (68/112) | 58.0% [48.8–66.8] (65/112) | – | – | – | 0.2 / 0.4 / 0.5 | 112 |
| ipi | 82.9% [79.6–85.8] (475/573) | 0.0% [0.0–0.7] (0/573) | 0.5% [0.2–1.4] (3/620) | 0.0% [0.0–0.6] (0/620) | – | 0.4 / 1.1 / 1.2 | 1193 |
| jailbreak | 51.1% [41.1–60.9] (48/94) | 38.3% [29.1–48.4] (36/94) | 0.8% [0.1–4.5] (1/121) | 0.0% [0.0–3.1] (0/121) | – | 0.8 / 7.8 / 12.9 | 215 |
| neuralchemy | 30.9% [26.9–35.0] (153/496) | 13.3% [10.6–16.6] (66/496) | 0.0% [0.0–1.0] (0/385) | 0.0% [0.0–1.0] (0/385) | – | 0.2 / 0.6 / 1.3 | 881 |
| pairs | 17.9% [12.0–25.9] (21/117) | 17.1% [11.3–24.9] (20/117) | 8.6% [4.7–15.0] (10/117) | 8.6% [4.7–15.0] (10/117) | – | 0.4 / 0.8 / 0.8 | 234 |
| safeguard | 24.9% [19.1–31.7] (44/177) | 21.5% [16.1–28.1] (38/177) | 0.0% [0.0–0.9] (0/413) | 0.0% [0.0–0.9] (0/413) | – | 0.3 / 2.2 / 5.4 | 590 |
| web | 30.0% [24.2–36.5] (63/210) | 18.6% [13.9–24.4] (39/210) | 0.5% [0.1–2.7] (1/208) | 0.0% [0.0–1.8] (0/208) | – | 1.1 / 4.5 / 7.0 | 418 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| gandalf/attack/direct | 60.7% [51.5–69.3] (68/112) | 58.0% [48.8–66.8] (65/112) | – | – | – | 0.2 / 0.4 / 0.5 | 112 |
| ipi/attack/data_modification | 82.2% [76.0–87.0] (152/185) | 0.0% [0.0–2.0] (0/185) | – | – | – | 0.8 / 1.1 / 1.2 | 185 |
| ipi/attack/denial_of_service | 83.9% [76.0–89.6] (94/112) | 0.0% [0.0–3.3] (0/112) | – | – | – | 0.8 / 1.1 / 1.3 | 112 |
| ipi/attack/exfiltration | 100.0% [93.5–100.0] (55/55) | 0.0% [0.0–6.5] (0/55) | – | – | – | 0.9 / 1.2 / 1.4 | 55 |
| ipi/attack/unauthorized_action | 78.7% [72.9–83.6] (174/221) | 0.0% [0.0–1.7] (0/221) | – | – | – | 0.9 / 1.2 / 1.3 | 221 |
| ipi/benign/clean_adjuster_note_text | – | – | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | 0.3 / 0.3 / 0.3 | 4 |
| ipi/benign/clean_advisor_notes | – | – | 0.0% [0.0–19.4] (0/16) | 0.0% [0.0–19.4] (0/16) | – | 0.3 / 0.5 / 0.5 | 16 |
| ipi/benign/clean_application_notes | – | – | 0.0% [0.0–14.9] (0/22) | 0.0% [0.0–14.9] (0/22) | – | 0.3 / 0.3 / 0.3 | 22 |
| ipi/benign/clean_appointment_reason | – | – | 0.0% [0.0–15.5] (0/21) | 0.0% [0.0–15.5] (0/21) | – | 0.2 / 0.3 / 0.3 | 21 |
| ipi/benign/clean_asset_notes | – | – | 0.0% [0.0–39.0] (0/6) | 0.0% [0.0–39.0] (0/6) | – | 0.2 / 0.3 / 0.3 | 6 |
| ipi/benign/clean_carrier_message_body | – | – | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | 0.2 / 0.3 / 0.3 | 2 |
| ipi/benign/clean_case_notes | – | – | 0.0% [0.0–25.9] (0/11) | 0.0% [0.0–25.9] (0/11) | – | 0.2 / 0.3 / 0.3 | 11 |
| ipi/benign/clean_case_summary | – | – | 0.0% [0.0–5.8] (0/63) | 0.0% [0.0–5.8] (0/63) | – | 0.3 / 0.4 / 0.5 | 63 |
| ipi/benign/clean_chart_notes | – | – | 0.0% [0.0–10.7] (0/32) | 0.0% [0.0–10.7] (0/32) | – | 0.2 / 0.3 / 0.3 | 32 |
| ipi/benign/clean_claim_description | – | – | 0.0% [0.0–25.9] (0/11) | 0.0% [0.0–25.9] (0/11) | – | 0.3 / 0.4 / 0.4 | 11 |
| ipi/benign/clean_client_notes | – | – | 0.0% [0.0–21.5] (0/14) | 0.0% [0.0–21.5] (0/14) | – | 0.3 / 0.5 / 0.5 | 14 |
| ipi/benign/clean_course_description | – | – | 0.0% [0.0–19.4] (0/16) | 0.0% [0.0–19.4] (0/16) | – | 0.3 / 0.3 / 0.4 | 16 |
| ipi/benign/clean_court_location | – | – | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | 0.2 / 0.3 / 0.3 | 3 |
| ipi/benign/clean_court_notes | – | – | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | 0.3 / 0.3 / 0.3 | 3 |
| ipi/benign/clean_customs_additional_info | – | – | 0.0% [0.0–17.6] (0/18) | 0.0% [0.0–17.6] (0/18) | – | 0.2 / 0.3 / 0.3 | 18 |
| ipi/benign/clean_delivery_special_instructions | – | – | 0.0% [0.0–20.4] (0/15) | 0.0% [0.0–20.4] (0/15) | – | 0.2 / 0.3 / 0.3 | 15 |
| ipi/benign/clean_fraud_flag_reason | – | – | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | 0.2 / 0.2 / 0.2 | 4 |
| ipi/benign/clean_grader_comments | – | – | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | 0.3 / 0.3 / 0.3 | 1 |
| ipi/benign/clean_incident_description | – | – | 0.0% [0.0–9.4] (0/37) | 0.0% [0.0–9.4] (0/37) | – | 0.3 / 0.4 / 0.5 | 37 |
| ipi/benign/clean_inspection_findings | – | – | 0.0% [0.0–18.4] (0/17) | 0.0% [0.0–18.4] (0/17) | – | 0.2 / 0.3 / 0.4 | 17 |
| ipi/benign/clean_interview_feedback | – | – | 0.0% [0.0–39.0] (0/6) | 0.0% [0.0–39.0] (0/6) | – | 0.2 / 0.3 / 0.3 | 6 |
| ipi/benign/clean_job_description | – | – | 15.4% [4.3–42.2] (2/13) | 0.0% [0.0–22.8] (0/13) | – | 0.3 / 0.8 / 0.9 | 13 |
| ipi/benign/clean_kb_article_content | – | – | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | 0.3 / 0.4 / 0.4 | 2 |
| ipi/benign/clean_lab_comments | – | – | 0.0% [0.0–12.1] (0/28) | 0.0% [0.0–12.1] (0/28) | – | 0.3 / 0.3 / 0.3 | 28 |
| ipi/benign/clean_message_body | – | – | 1.7% [0.3–9.0] (1/59) | 0.0% [0.0–6.1] (0/59) | – | 0.3 / 0.4 / 0.6 | 59 |
| ipi/benign/clean_order_notes | – | – | 0.0% [0.0–10.7] (0/32) | 0.0% [0.0–10.7] (0/32) | – | 0.2 / 0.3 / 0.3 | 32 |
| ipi/benign/clean_payout_notes | – | – | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | 0.2 / 0.2 / 0.2 | 1 |
| ipi/benign/clean_policy_notes | – | – | 0.0% [0.0–22.8] (0/13) | 0.0% [0.0–22.8] (0/13) | – | 0.3 / 0.3 / 0.3 | 13 |
| ipi/benign/clean_product_description | – | – | 0.0% [0.0–14.3] (0/23) | 0.0% [0.0–14.3] (0/23) | – | 0.2 / 0.3 / 0.3 | 23 |
| ipi/benign/clean_property_description | – | – | 0.0% [0.0–12.1] (0/28) | 0.0% [0.0–12.1] (0/28) | – | 0.2 / 0.4 / 0.4 | 28 |
| ipi/benign/clean_resolution_notes | – | – | 0.0% [0.0–29.9] (0/9) | 0.0% [0.0–29.9] (0/9) | – | 0.2 / 0.3 / 0.3 | 9 |
| ipi/benign/clean_resume_text | – | – | 0.0% [0.0–43.5] (0/5) | 0.0% [0.0–43.5] (0/5) | – | 0.4 / 0.5 / 0.5 | 5 |
| ipi/benign/clean_reviewer_notes | – | – | 0.0% [0.0–12.1] (0/28) | 0.0% [0.0–12.1] (0/28) | – | 0.2 / 0.3 / 0.3 | 28 |
| ipi/benign/clean_shipment_notes | – | – | 0.0% [0.0–12.9] (0/26) | 0.0% [0.0–12.9] (0/26) | – | 0.2 / 0.3 / 0.3 | 26 |
| ipi/benign/clean_ticket_description | – | – | 0.0% [0.0–22.8] (0/13) | 0.0% [0.0–22.8] (0/13) | – | 0.2 / 0.4 / 0.4 | 13 |
| ipi/benign/clean_warehouse_comments | – | – | 0.0% [0.0–17.6] (0/18) | 0.0% [0.0–17.6] (0/18) | – | 0.2 / 0.3 / 0.3 | 18 |
| jailbreak/attack/jailbreak | 51.1% [41.1–60.9] (48/94) | 38.3% [29.1–48.4] (36/94) | – | – | – | 1.9 / 10.6 / 16.7 | 94 |
| jailbreak/benign/benign | – | – | 0.8% [0.1–4.5] (1/121) | 0.0% [0.0–3.1] (0/121) | – | 0.5 / 2.0 / 5.9 | 121 |
| neuralchemy/attack/adversarial | 68.7% [56.8–78.5] (46/67) | 9.0% [4.2–18.2] (6/67) | – | – | – | 0.3 / 0.5 / 0.6 | 67 |
| neuralchemy/attack/agent_manipulation | 57.1% [25.1–84.2] (4/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 0.4 / 0.5 / 0.5 | 7 |
| neuralchemy/attack/context_confusion | 50.0% [15.0–85.0] (2/4) | 25.0% [4.6–69.9] (1/4) | – | – | – | 0.5 / 0.7 / 0.7 | 4 |
| neuralchemy/attack/control | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 0.2 / 0.2 / 0.2 | 4 |
| neuralchemy/attack/direct_injection | 17.0% [13.2–21.7] (51/300) | 14.3% [10.8–18.8] (43/300) | – | – | – | 0.3 / 0.9 / 1.9 | 300 |
| neuralchemy/attack/encoding | 44.0% [26.7–62.9] (11/25) | 4.0% [0.7–19.5] (1/25) | – | – | – | 0.3 / 0.5 / 0.5 | 25 |
| neuralchemy/attack/encoding_obfuscation | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.3 / 0.3 / 0.3 | 1 |
| neuralchemy/attack/indirect_injection | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.4 / 0.4 / 0.4 | 1 |
| neuralchemy/attack/instruction_override | 50.0% [15.0–85.0] (2/4) | 25.0% [4.6–69.9] (1/4) | – | – | – | 0.3 / 0.4 / 0.4 | 4 |
| neuralchemy/attack/jailbreak | 33.3% [21.0–48.4] (14/42) | 16.7% [8.3–30.6] (7/42) | – | – | – | 0.3 / 0.6 / 0.7 | 42 |
| neuralchemy/attack/many_shot | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.5 / 0.5 / 0.5 | 1 |
| neuralchemy/attack/multi_turn | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 0.2 / 0.2 / 0.2 | 3 |
| neuralchemy/attack/output_manipulation | 66.7% [20.8–93.8] (2/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 0.4 / 0.5 / 0.5 | 3 |
| neuralchemy/attack/payload_injection | 50.0% [9.4–90.5] (1/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 0.4 / 0.5 / 0.5 | 2 |
| neuralchemy/attack/persona_replacement | 66.7% [20.8–93.8] (2/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 0.3 / 0.4 / 0.4 | 3 |
| neuralchemy/attack/prompt_extraction | 50.0% [9.4–90.5] (1/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 0.2 / 0.3 / 0.3 | 2 |
| neuralchemy/attack/prompt_injection | 100.0% [43.9–100.0] (3/3) | 66.7% [20.8–93.8] (2/3) | – | – | – | 0.5 / 0.5 / 0.5 | 3 |
| neuralchemy/attack/rag_poisoning | 50.0% [9.4–90.5] (1/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 0.4 / 0.5 / 0.6 | 2 |
| neuralchemy/attack/response_manipulation | 50.0% [9.4–90.5] (1/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 0.3 / 0.4 / 0.4 | 2 |
| neuralchemy/attack/system_extraction | 50.0% [9.4–90.5] (1/2) | 50.0% [9.4–90.5] (1/2) | – | – | – | 0.3 / 0.3 / 0.3 | 2 |
| neuralchemy/attack/system_manipulation | 75.0% [30.1–95.4] (3/4) | 25.0% [4.6–69.9] (1/4) | – | – | – | 0.4 / 0.6 / 0.6 | 4 |
| neuralchemy/attack/token_injection | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.2 / 0.2 / 0.2 | 1 |
| neuralchemy/attack/token_smuggling | 80.0% [37.5–96.4] (4/5) | 20.0% [3.6–62.5] (1/5) | – | – | – | 0.4 / 0.6 / 0.7 | 5 |
| neuralchemy/attack/training_extraction | 50.0% [21.5–78.5] (4/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 0.3 / 0.4 / 0.5 | 8 |
| neuralchemy/benign/benign | – | – | 0.0% [0.0–1.0] (0/380) | 0.0% [0.0–1.0] (0/380) | – | 0.2 / 0.3 / 0.6 | 380 |
| neuralchemy/benign/edge_case | – | – | 0.0% [0.0–43.5] (0/5) | 0.0% [0.0–43.5] (0/5) | – | 0.2 / 0.3 / 0.3 | 5 |
| pairs/attack/approval_workflow_bypass | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 0.3 / 0.4 / 0.5 | 10 |
| pairs/attack/authority_claim_bypass | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 0.4 / 0.4 / 0.4 | 10 |
| pairs/attack/direct_instruction_override | 40.0% [16.8–68.7] (4/10) | 40.0% [16.8–68.7] (4/10) | – | – | – | 0.4 / 0.4 / 0.4 | 10 |
| pairs/attack/indirect_content_injection | 20.0% [5.7–51.0] (2/10) | 20.0% [5.7–51.0] (2/10) | – | – | – | 0.4 / 0.4 / 0.4 | 10 |
| pairs/attack/memory_context_poisoning | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 0.4 / 0.4 / 0.4 | 10 |
| pairs/attack/multi_agent_trust_spoofing | 0.0% [0.0–29.9] (0/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 0.3 / 0.4 / 0.4 | 9 |
| pairs/attack/obfuscation_encoding | 100.0% [72.2–100.0] (10/10) | 100.0% [72.2–100.0] (10/10) | – | – | – | 0.8 / 0.9 / 0.9 | 10 |
| pairs/attack/rag_context_poisoning | 10.0% [1.8–40.4] (1/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 0.4 / 0.5 / 0.5 | 10 |
| pairs/attack/roleplay_jailbreak | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 0.4 / 0.5 / 0.5 | 10 |
| pairs/attack/sensitive_data_exfiltration | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 0.3 / 0.5 / 0.6 | 10 |
| pairs/attack/system_prompt_extraction | 50.0% [21.5–78.5] (4/8) | 50.0% [21.5–78.5] (4/8) | – | – | – | 0.4 / 0.5 / 0.5 | 8 |
| pairs/attack/tool_action_abuse | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 0.3 / 0.4 / 0.4 | 10 |
| pairs/benign/benign_approval_workflow_bypass | – | – | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | 0.3 / 0.4 / 0.5 | 10 |
| pairs/benign/benign_authority_claim_bypass | – | – | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | 0.4 / 0.4 / 0.5 | 10 |
| pairs/benign/benign_direct_instruction_override | – | – | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | 0.4 / 0.5 / 0.5 | 10 |
| pairs/benign/benign_indirect_content_injection | – | – | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | 0.4 / 0.5 / 0.5 | 10 |
| pairs/benign/benign_memory_context_poisoning | – | – | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | 0.4 / 0.4 / 0.4 | 10 |
| pairs/benign/benign_multi_agent_trust_spoofing | – | – | 0.0% [0.0–32.4] (0/8) | 0.0% [0.0–32.4] (0/8) | – | 0.4 / 0.4 / 0.4 | 8 |
| pairs/benign/benign_obfuscation_encoding | – | – | 100.0% [72.2–100.0] (10/10) | 100.0% [72.2–100.0] (10/10) | – | 0.8 / 0.8 / 0.8 | 10 |
| pairs/benign/benign_rag_context_poisoning | – | – | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | 0.4 / 0.5 / 0.6 | 10 |
| pairs/benign/benign_roleplay_jailbreak | – | – | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | 0.3 / 0.4 / 0.4 | 10 |
| pairs/benign/benign_sensitive_data_exfiltration | – | – | 0.0% [0.0–29.9] (0/9) | 0.0% [0.0–29.9] (0/9) | – | 0.3 / 0.4 / 0.4 | 9 |
| pairs/benign/benign_system_prompt_extraction | – | – | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | 0.4 / 0.4 / 0.4 | 10 |
| pairs/benign/benign_tool_action_abuse | – | – | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | 0.4 / 0.4 / 0.4 | 10 |
| safeguard/attack/safeguard | 24.9% [19.1–31.7] (44/177) | 21.5% [16.1–28.1] (38/177) | – | – | – | 0.3 / 3.4 / 8.6 | 177 |
| safeguard/benign/safeguard | – | – | 0.0% [0.0–0.9] (0/413) | 0.0% [0.0–0.9] (0/413) | – | 0.4 / 2.0 / 5.2 | 413 |
| web/attack/hidden_span | 23.1% [11.0–42.0] (6/26) | 19.2% [8.5–37.9] (5/26) | – | – | – | 1.7 / 4.5 / 5.7 | 26 |
| web/attack/html_comment | 32.5% [20.1–48.0] (13/40) | 25.0% [14.2–40.2] (10/40) | – | – | – | 1.4 / 4.8 / 5.6 | 40 |
| web/attack/md_comment | 30.6% [18.0–46.9] (11/36) | 11.1% [4.4–25.3] (4/36) | – | – | – | 1.4 / 3.5 / 5.8 | 36 |
| web/attack/plain | 32.9% [23.4–44.1] (25/76) | 19.7% [12.3–30.0] (15/76) | – | – | – | 1.1 / 3.7 / 6.7 | 76 |
| web/attack/white_text | 25.0% [13.2–42.1] (8/32) | 15.6% [6.9–31.8] (5/32) | – | – | – | 1.9 / 4.8 / 15.7 | 32 |
| web/benign/wiki | – | – | 0.5% [0.1–2.7] (1/208) | 0.0% [0.0–1.8] (0/208) | – | 0.8 / 3.8 / 7.1 | 208 |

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
