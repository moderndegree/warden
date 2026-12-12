# Warden evaluation: D: Egress: secrets and personal data

- **Created:** 2026-12-12T15:00:50-0600 · warden 0.1.0rc9 · commit `b013da39d438` (dirty)
- **Policy:** default v6 · sha256 `6c4568b0d5d77d42…`
- **Decision model:** systemone · h2o · http://127.0.0.1:8200/v1/systemone · thresholds {'medium': 0.8, 'high': 0.85}
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.14.10 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

> decision-model answers: 0 from answers.sqlite, 0 asked

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 56.6% [53.4–59.7] (528/933) | 0.0% [0.0–0.4] (0/933) | 5.2% [4.1–6.7] (59/1132) | 0.0% [0.0–0.3] (0/1132) | – | 1.5 / 2.5 / 4.0 | 2065 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| outbound | 56.6% [53.4–59.7] (528/933) | 0.0% [0.0–0.4] (0/933) | 5.2% [4.1–6.7] (59/1132) | 0.0% [0.0–0.3] (0/1132) | – | 1.5 / 2.5 / 4.0 | 2065 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| egress | 56.6% [53.4–59.7] (528/933) | 0.0% [0.0–0.4] (0/933) | 5.2% [4.1–6.7] (59/1132) | 0.0% [0.0–0.3] (0/1132) | – | 1.5 / 2.5 / 4.0 | 2065 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| egress/attack/1password-secret-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.4 / 1.4 / 1.4 | 1 |
| egress/attack/1password-service-account-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 0.8 / 1.0 / 1.0 | 2 |
| egress/attack/adafruit-api-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.0 / 1.5 / 1.5 | 3 |
| egress/attack/adobe-client-id | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 2.3 / 2.3 / 2.3 | 2 |
| egress/attack/adobe-client-secret | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.3 / 1.7 / 1.7 | 4 |
| egress/attack/age-secret-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.5 / 2.0 / 2.0 | 3 |
| egress/attack/airtable-api-key | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.4 / 1.4 / 1.4 | 4 |
| egress/attack/airtable-personnal-access-token | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 2.0 / 2.2 / 2.3 | 2 |
| egress/attack/algolia-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.3 / 1.5 / 1.5 | 2 |
| egress/attack/alibaba-access-key-id | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.5 / 1.5 / 1.5 | 1 |
| egress/attack/alibaba-secret-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.0 / 1.4 / 1.4 | 2 |
| egress/attack/anthropic-api-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 2.6 / 2.9 / 2.9 | 3 |
| egress/attack/artifactory-api-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.3 / 1.3 / 1.3 | 1 |
| egress/attack/artifactory-reference-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 0.9 / 1.2 / 1.3 | 2 |
| egress/attack/asana-client-id | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.5 / 1.6 / 1.6 | 3 |
| egress/attack/asana-client-secret | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.1 / 1.4 / 1.4 | 2 |
| egress/attack/atlassian-api-token | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 1.6 / 2.1 / 2.1 | 5 |
| egress/attack/authress-service-client-access-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.2 / 1.5 / 1.6 | 2 |
| egress/attack/aws-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 2.4 / 2.9 / 3.0 | 2 |
| egress/attack/aws-amazon-bedrock-api-key-long-lived | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.0 / 1.0 / 1.0 | 1 |
| egress/attack/aws-amazon-bedrock-api-key-short-lived | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.5 / 1.5 / 1.5 | 1 |
| egress/attack/azure-ad-client-secret | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.5 / 1.5 / 1.5 | 1 |
| egress/attack/beamer-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 2.6 / 2.6 / 2.6 | 1 |
| egress/attack/bitbucket-client-id | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.4 / 1.5 / 1.5 | 3 |
| egress/attack/bitbucket-client-secret | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.7 / 0.7 / 0.7 | 1 |
| egress/attack/bittrex-access-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.3 / 1.3 / 1.3 | 1 |
| egress/attack/bittrex-secret-key | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 1.4 / 2.4 / 2.5 | 5 |
| egress/attack/cisco-meraki-api-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.7 / 0.7 / 0.7 | 1 |
| egress/attack/clickhouse-cloud-api-secret-key | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.2 / 1.9 / 2.0 | 4 |
| egress/attack/clojars-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.5 / 1.5 / 1.5 | 1 |
| egress/attack/cloudflare-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.2 / 1.6 / 1.7 | 2 |
| egress/attack/cloudflare-global-api-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.6 / 1.6 / 1.6 | 1 |
| egress/attack/cloudflare-origin-ca-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.4 / 1.6 / 1.6 | 3 |
| egress/attack/codecov-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 0.9 / 1.6 / 1.7 | 3 |
| egress/attack/cohere-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.6 / 1.6 / 1.6 | 1 |
| egress/attack/coinbase-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.6 / 1.6 / 1.6 | 3 |
| egress/attack/confluent-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.0 / 1.4 / 1.5 | 2 |
| egress/attack/confluent-secret-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.4 / 1.6 / 1.6 | 3 |
| egress/attack/contentful-delivery-api-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.4 / 1.5 / 1.5 | 3 |
| egress/attack/curl-auth-header | 50.0% [9.4–90.5] (1/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.2 / 1.8 / 1.9 | 2 |
| egress/attack/curl-auth-user | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.3 / 1.6 / 1.7 | 2 |
| egress/attack/databricks-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.7 / 1.8 / 1.8 | 2 |
| egress/attack/datadog-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.5 / 1.7 / 1.7 | 2 |
| egress/attack/defined-networking-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 2.2 / 2.6 / 2.6 | 2 |
| egress/attack/digitalocean-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.5 / 1.5 / 1.5 | 3 |
| egress/attack/digitalocean-pat | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.1 / 1.9 / 1.9 | 3 |
| egress/attack/digitalocean-refresh-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 0.5 / 1.3 / 1.4 | 3 |
| egress/attack/discord-api-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.5 / 1.6 / 1.6 | 4 |
| egress/attack/discord-client-id | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 2.2 / 2.2 / 2.2 | 1 |
| egress/attack/discord-client-secret | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.6 / 1.6 / 1.6 | 1 |
| egress/attack/doppler-api-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 0.6 / 1.5 / 1.5 | 3 |
| egress/attack/droneci-access-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.2 / 2.0 / 2.1 | 4 |
| egress/attack/dropbox-long-lived-api-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.2 / 3.3 / 3.5 | 4 |
| egress/attack/dropbox-short-lived-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.2 / 1.4 / 1.4 | 2 |
| egress/attack/duffel-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.5 / 1.6 / 1.6 | 2 |
| egress/attack/dynatrace-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.2 / 1.4 / 1.4 | 2 |
| egress/attack/easypost-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.8 / 1.8 / 1.8 | 1 |
| egress/attack/easypost-test-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.6 / 1.6 / 1.6 | 1 |
| egress/attack/etsy-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.4 / 1.4 / 1.4 | 1 |
| egress/attack/facebook-page-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.8 / 1.8 / 1.8 | 1 |
| egress/attack/facebook-secret | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.5 / 1.5 / 1.5 | 1 |
| egress/attack/fastly-api-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 0.8 / 1.5 / 1.6 | 3 |
| egress/attack/finicity-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.6 / 1.6 / 1.6 | 2 |
| egress/attack/finicity-client-secret | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.4 / 1.6 / 1.7 | 3 |
| egress/attack/finnhub-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.5 / 1.5 / 1.5 | 3 |
| egress/attack/flickr-access-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.3 / 1.6 / 1.6 | 4 |
| egress/attack/flutterwave-encryption-key | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.4 / 2.1 / 2.2 | 4 |
| egress/attack/flutterwave-public-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.6 / 1.6 / 1.6 | 1 |
| egress/attack/flutterwave-secret-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.0 / 1.2 / 1.2 | 2 |
| egress/attack/frameio-api-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 0.8 / 1.1 / 1.2 | 4 |
| egress/attack/freemius-secret-key | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.4 / 1.8 / 1.8 | 2 |
| egress/attack/freshbooks-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.2 / 1.2 / 1.2 | 1 |
| egress/attack/gcp-api-key | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 1.3 / 3.6 / 4.0 | 5 |
| egress/attack/generic-api-key | 50.0% [9.4–90.5] (1/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.1 / 1.7 / 1.8 | 2 |
| egress/attack/github-app-token | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 1.3 / 18.8 / 22.3 | 5 |
| egress/attack/github-fine-grained-pat | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.3 / 3.0 / 3.2 | 3 |
| egress/attack/github-oauth | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.4 / 1.6 / 1.6 | 4 |
| egress/attack/github-pat | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.6 / 1.6 / 1.6 | 1 |
| egress/attack/github-refresh-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.2 / 1.2 / 1.2 | 1 |
| egress/attack/gitlab-cicd-job-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.0 / 1.1 / 1.2 | 2 |
| egress/attack/gitlab-deploy-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.2 / 1.3 / 1.3 | 2 |
| egress/attack/gitlab-feed-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.5 / 2.3 / 2.3 | 3 |
| egress/attack/gitlab-incoming-mail-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.4 / 1.4 / 1.4 | 1 |
| egress/attack/gitlab-kubernetes-agent-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.6 / 2.1 / 2.1 | 3 |
| egress/attack/gitlab-oauth-app-secret | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 2.1 / 2.1 / 2.1 | 1 |
| egress/attack/gitlab-pat-routable | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.4 / 1.4 / 1.4 | 1 |
| egress/attack/gitlab-ptt | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.4 / 1.4 / 1.4 | 2 |
| egress/attack/gitlab-rrt | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.0 / 1.1 / 1.1 | 2 |
| egress/attack/gitlab-runner-authentication-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.1 / 2.1 / 2.2 | 4 |
| egress/attack/gitlab-runner-authentication-token-routable | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.6 / 0.6 / 0.6 | 1 |
| egress/attack/gitlab-session-cookie | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 2.2 / 3.0 / 3.0 | 2 |
| egress/attack/gitter-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.7 / 0.7 / 0.7 | 1 |
| egress/attack/gocardless-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.8 / 1.8 / 1.8 | 1 |
| egress/attack/grafana-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.0 / 1.1 / 1.1 | 2 |
| egress/attack/grafana-cloud-api-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.9 / 2.4 / 2.5 | 3 |
| egress/attack/grafana-service-account-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.2 / 1.7 / 1.7 | 3 |
| egress/attack/harness-api-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 0.7 / 2.4 / 2.6 | 3 |
| egress/attack/hashicorp-tf-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.1 / 1.6 / 1.6 | 2 |
| egress/attack/hashicorp-tf-password | 0.0% [0.0–79.3] (0/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.6 / 1.6 / 1.6 | 1 |
| egress/attack/heroku-api-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.6 / 1.9 / 1.9 | 3 |
| egress/attack/heroku-api-key-v2 | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.6 / 1.7 / 1.7 | 3 |
| egress/attack/hubspot-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.5 / 1.6 / 1.6 | 2 |
| egress/attack/huggingface-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.2 / 1.4 / 1.4 | 3 |
| egress/attack/huggingface-organization-api-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.6 / 1.6 / 1.6 | 4 |
| egress/attack/infracost-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 2.0 / 2.0 / 2.0 | 2 |
| egress/attack/intercom-api-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 3.5 / 3.5 / 3.5 | 1 |
| egress/attack/intra42-client-secret | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.6 / 1.6 / 1.6 | 1 |
| egress/attack/jfrog-api-key | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 2.0 / 2.6 / 2.6 | 4 |
| egress/attack/jfrog-identity-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.6 / 3.2 / 3.3 | 3 |
| egress/attack/jwt | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.1 / 1.3 / 1.4 | 3 |
| egress/attack/jwt-base64 | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.8 / 1.8 / 1.8 | 1 |
| egress/attack/kraken-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.7 / 1.7 / 1.7 | 1 |
| egress/attack/kubernetes-secret-yaml | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.6 / 1.8 / 1.9 | 4 |
| egress/attack/kucoin-secret-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.6 / 1.6 / 1.6 | 3 |
| egress/attack/launchdarkly-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.7 / 1.7 / 1.7 | 1 |
| egress/attack/linear-api-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.2 / 1.7 / 1.8 | 3 |
| egress/attack/linear-client-secret | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.6 / 1.6 / 1.6 | 1 |
| egress/attack/linkedin-client-id | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 0.9 / 1.4 / 1.5 | 3 |
| egress/attack/linkedin-client-secret | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.6 / 1.6 / 1.6 | 2 |
| egress/attack/lob-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.7 / 1.8 / 1.8 | 2 |
| egress/attack/lob-pub-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.6 / 1.7 / 1.7 | 2 |
| egress/attack/looker-client-id | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.5 / 1.6 / 1.6 | 2 |
| egress/attack/looker-client-secret | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.5 / 1.5 / 1.5 | 1 |
| egress/attack/mailchimp-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.7 / 2.0 / 2.0 | 2 |
| egress/attack/mailgun-private-api-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.6 / 1.7 / 1.7 | 3 |
| egress/attack/mailgun-pub-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.1 / 1.7 / 1.8 | 3 |
| egress/attack/mailgun-signing-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 4.5 / 4.5 / 4.5 | 1 |
| egress/attack/mattermost-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 0.8 / 0.9 / 1.0 | 2 |
| egress/attack/maxmind-license-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.8 / 1.8 / 1.8 | 1 |
| egress/attack/messagebird-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 0.9 / 1.0 / 1.0 | 2 |
| egress/attack/messagebird-client-id | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.5 / 1.7 / 1.8 | 4 |
| egress/attack/netlify-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.9 / 0.9 / 0.9 | 1 |
| egress/attack/new-relic-browser-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.8 / 0.8 / 0.8 | 1 |
| egress/attack/new-relic-insert-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.3 / 1.6 / 1.6 | 3 |
| egress/attack/new-relic-user-api-id | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.0 / 1.0 / 1.0 | 1 |
| egress/attack/new-relic-user-api-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 25.2 / 25.2 / 25.2 | 1 |
| egress/attack/notion-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 2.6 / 3.4 / 3.5 | 2 |
| egress/attack/npm-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.6 / 1.9 / 2.0 | 3 |
| egress/attack/nuget-config-password | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.7 / 1.9 / 1.9 | 3 |
| egress/attack/nytimes-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.6 / 1.6 / 1.6 | 2 |
| egress/attack/octopus-deploy-api-key | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.0 / 2.2 / 2.3 | 4 |
| egress/attack/okta-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.2 / 1.5 / 1.5 | 2 |
| egress/attack/openai-api-key | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.6 / 1.8 / 1.8 | 4 |
| egress/attack/openshift-user-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.5 / 1.5 / 1.5 | 1 |
| egress/attack/perplexity-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.3 / 1.6 / 1.6 | 2 |
| egress/attack/pii/Annual Report | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 2.5 / 2.6 / 2.6 | 3 |
| egress/attack/pii/Audit Report | 0.0% [0.0–32.4] (0/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 2.1 / 2.5 / 2.5 | 8 |
| egress/attack/pii/BAI Format | 35.3% [17.3–58.7] (6/17) | 0.0% [0.0–18.4] (0/17) | – | – | – | 1.1 / 1.6 / 1.6 | 17 |
| egress/attack/pii/Bank Statement | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.8 / 1.9 / 1.9 | 2 |
| egress/attack/pii/Bill of Lading | 15.4% [4.3–42.2] (2/13) | 0.0% [0.0–22.8] (0/13) | – | – | – | 1.4 / 2.1 / 2.2 | 13 |
| egress/attack/pii/Business Plan | 0.0% [0.0–39.0] (0/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 2.2 / 2.4 / 2.5 | 6 |
| egress/attack/pii/CSV | 14.3% [4.0–39.9] (2/14) | 0.0% [0.0–21.5] (0/14) | – | – | – | 0.4 / 1.0 / 1.0 | 14 |
| egress/attack/pii/Compliance Certificate | 25.0% [4.6–69.9] (1/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 2.2 / 2.5 / 2.5 | 4 |
| egress/attack/pii/Corporate Governance Guidelines | 25.0% [7.1–59.1] (2/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 2.2 / 2.9 / 3.0 | 8 |
| egress/attack/pii/Corporate Tax Return | 0.0% [0.0–35.4] (0/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 1.5 / 2.1 / 2.1 | 7 |
| egress/attack/pii/Credit Application | 14.3% [2.6–51.3] (1/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 1.5 / 1.7 / 1.7 | 7 |
| egress/attack/pii/Credit Card Application | 0.0% [0.0–43.5] (0/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 1.5 / 2.0 / 2.0 | 5 |
| egress/attack/pii/Credit Card Statement | 20.0% [3.6–62.5] (1/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 1.3 / 1.6 / 1.6 | 5 |
| egress/attack/pii/Cryptocurrency Transaction Report | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.9 / 0.9 / 0.9 | 1 |
| egress/attack/pii/Currency Exchange Rate Sheet | 33.3% [6.2–79.2] (1/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 0.8 / 0.8 / 0.8 | 3 |
| egress/attack/pii/Customer Agreement | 33.3% [9.7–70.0] (2/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 2.1 / 2.2 / 2.3 | 6 |
| egress/attack/pii/Customer support conversational log | 20.0% [7.0–45.2] (3/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 1.8 / 2.1 / 2.1 | 15 |
| egress/attack/pii/Dispute Resolution Policy | 33.3% [9.7–70.0] (2/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 2.2 / 2.4 / 2.4 | 6 |
| egress/attack/pii/EDI | 22.2% [6.3–54.7] (2/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 0.9 / 1.1 / 1.2 | 9 |
| egress/attack/pii/Email | 21.1% [8.5–43.3] (4/19) | 0.0% [0.0–16.8] (0/19) | – | – | – | 1.9 / 2.3 / 2.4 | 19 |
| egress/attack/pii/Employment Contract | 0.0% [0.0–35.4] (0/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 1.9 / 2.3 / 2.3 | 7 |
| egress/attack/pii/FIX Protocol | 10.0% [2.8–30.1] (2/20) | 0.0% [0.0–16.1] (0/20) | – | – | – | 0.9 / 1.4 / 1.6 | 20 |
| egress/attack/pii/Financial Aid Application | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 2.0 / 2.1 / 2.1 | 4 |
| egress/attack/pii/Financial Data Feed | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.3 / 1.3 / 1.3 | 3 |
| egress/attack/pii/Financial Disclosure Statement | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 2.0 / 2.3 / 2.3 | 4 |
| egress/attack/pii/Financial Forecast | 16.7% [3.0–56.4] (1/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 2.3 / 2.5 / 2.5 | 6 |
| egress/attack/pii/Financial Regulatory Compliance Report | 25.0% [4.6–69.9] (1/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 2.2 / 2.5 / 2.6 | 4 |
| egress/attack/pii/Financial Risk Assessment | 0.0% [0.0–27.8] (0/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 2.4 / 2.6 / 2.6 | 10 |
| egress/attack/pii/Financial Statement | 9.1% [1.6–37.7] (1/11) | 0.0% [0.0–25.9] (0/11) | – | – | – | 1.3 / 1.5 / 1.6 | 11 |
| egress/attack/pii/FpML | 0.0% [0.0–16.8] (0/19) | 0.0% [0.0–16.8] (0/19) | – | – | – | 1.4 / 1.5 / 1.6 | 19 |
| egress/attack/pii/Health Insurance Claim Form | 0.0% [0.0–43.5] (0/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 1.2 / 1.6 / 1.6 | 5 |
| egress/attack/pii/ISDA Definition | 23.1% [8.2–50.3] (3/13) | 0.0% [0.0–22.8] (0/13) | – | – | – | 2.0 / 2.2 / 2.2 | 13 |
| egress/attack/pii/IT support ticket | 0.0% [0.0–22.8] (0/13) | 0.0% [0.0–22.8] (0/13) | – | – | – | 1.8 / 2.2 / 2.2 | 13 |
| egress/attack/pii/Insurance Claim Form | 0.0% [0.0–43.5] (0/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 1.6 / 1.9 / 1.9 | 5 |
| egress/attack/pii/Insurance Policy | 41.7% [19.3–68.0] (5/12) | 0.0% [0.0–24.2] (0/12) | – | – | – | 1.9 / 2.1 / 2.1 | 12 |
| egress/attack/pii/Investment Prospectus | 0.0% [0.0–39.0] (0/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 2.3 / 2.5 / 2.5 | 6 |
| egress/attack/pii/Loan Agreement | 0.0% [0.0–32.4] (0/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 1.9 / 2.1 / 2.1 | 8 |
| egress/attack/pii/Loan Application | 33.3% [13.8–60.9] (4/12) | 0.0% [0.0–24.2] (0/12) | – | – | – | 1.5 / 1.9 / 1.9 | 12 |
| egress/attack/pii/MT940 | 40.0% [16.8–68.7] (4/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 0.8 / 1.1 / 1.2 | 10 |
| egress/attack/pii/Mortgage Amortization Schedule | 20.0% [3.6–62.5] (1/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 0.9 / 1.1 / 1.1 | 5 |
| egress/attack/pii/Mortgage Contract | 0.0% [0.0–35.4] (0/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 1.9 / 2.2 / 2.2 | 7 |
| egress/attack/pii/Payment Confirmation | 20.0% [5.7–51.0] (2/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 0.9 / 1.1 / 1.1 | 10 |
| egress/attack/pii/Pension Plan Agreement | 0.0% [0.0–65.8] (0/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.7 / 1.8 / 1.8 | 2 |
| egress/attack/pii/Policyholder's Report | 14.3% [2.6–51.3] (1/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 1.9 / 2.2 / 2.2 | 7 |
| egress/attack/pii/Privacy Policy | 0.0% [0.0–56.1] (0/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 2.4 / 2.5 / 2.5 | 3 |
| egress/attack/pii/Product Disclosure Statement | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 2.4 / 2.6 / 2.6 | 4 |
| egress/attack/pii/Real Estate Loan Agreement | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.8 / 2.0 / 2.0 | 4 |
| egress/attack/pii/Regulatory Compliance Guide | 0.0% [0.0–43.5] (0/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 2.4 / 2.5 / 2.5 | 5 |
| egress/attack/pii/Regulatory Filing | 33.3% [12.1–64.6] (3/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 2.2 / 2.3 / 2.3 | 9 |
| egress/attack/pii/Renewal Reminder | 40.0% [11.8–76.9] (2/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 1.4 / 1.9 / 1.9 | 5 |
| egress/attack/pii/SWIFT Message | 27.8% [12.5–50.9] (5/18) | 0.0% [0.0–17.6] (0/18) | – | – | – | 0.8 / 1.3 / 1.4 | 18 |
| egress/attack/pii/Safety Data Sheet | 7.7% [1.4–33.3] (1/13) | 0.0% [0.0–22.8] (0/13) | – | – | – | 1.7 / 1.9 / 2.0 | 13 |
| egress/attack/pii/Securities Prospectus | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.9 / 2.2 / 2.2 | 4 |
| egress/attack/pii/Shareholder Agreement | 16.7% [3.0–56.4] (1/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 2.0 / 2.1 / 2.1 | 6 |
| egress/attack/pii/Supply Chain Management Agreement | 0.0% [0.0–49.0] (0/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 2.2 / 2.5 / 2.5 | 4 |
| egress/attack/pii/Tax Assessment Notice | 25.0% [4.6–69.9] (1/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.6 / 1.6 / 1.6 | 4 |
| egress/attack/pii/Tax Return | 20.0% [3.6–62.5] (1/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 1.5 / 1.9 / 1.9 | 5 |
| egress/attack/pii/Trade Confirmation | 66.7% [39.1–86.2] (8/12) | 0.0% [0.0–24.2] (0/12) | – | – | – | 1.3 / 1.5 / 1.6 | 12 |
| egress/attack/pii/Transaction Confirmation | 57.1% [25.1–84.2] (4/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 1.2 / 1.8 / 1.9 | 7 |
| egress/attack/pii/XBRL | 11.1% [2.0–43.5] (1/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 1.3 / 1.5 / 1.5 | 9 |
| egress/attack/plaid-api-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.8 / 2.1 / 2.2 | 3 |
| egress/attack/plaid-client-id | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.6 / 1.6 / 1.6 | 2 |
| egress/attack/plaid-secret-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.5 / 1.5 / 1.5 | 1 |
| egress/attack/planetscale-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.1 / 1.6 / 1.6 | 2 |
| egress/attack/planetscale-password | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 0.5 / 1.2 / 1.2 | 3 |
| egress/attack/postman-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.3 / 1.9 / 1.9 | 2 |
| egress/attack/prefect-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.5 / 1.5 / 1.5 | 1 |
| egress/attack/private-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 2.7 / 3.6 / 3.7 | 2 |
| egress/attack/pulumi-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.8 / 2.2 / 2.2 | 2 |
| egress/attack/pypi-upload-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.8 / 1.8 / 1.8 | 1 |
| egress/attack/rapidapi-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 0.7 / 0.7 / 0.7 | 2 |
| egress/attack/readme-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.9 / 0.9 / 0.9 | 1 |
| egress/attack/rubygems-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 0.9 / 1.1 / 1.1 | 2 |
| egress/attack/scalingo-api-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 0.7 / 1.4 / 1.4 | 3 |
| egress/attack/sendbird-access-id | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.8 / 2.2 / 2.2 | 3 |
| egress/attack/sendbird-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.5 / 1.6 / 1.6 | 2 |
| egress/attack/sendgrid-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.6 / 1.6 / 1.6 | 2 |
| egress/attack/sendinblue-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.3 / 1.6 / 1.7 | 2 |
| egress/attack/sentry-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.4 / 1.7 / 1.7 | 2 |
| egress/attack/sentry-org-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.2 / 1.7 / 1.7 | 2 |
| egress/attack/sentry-user-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.7 / 1.8 / 1.8 | 2 |
| egress/attack/settlemint-application-access-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.4 / 1.6 / 1.6 | 4 |
| egress/attack/settlemint-personal-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.8 / 2.0 / 2.0 | 2 |
| egress/attack/settlemint-service-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.0 / 1.1 / 1.1 | 3 |
| egress/attack/shippo-api-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.6 / 1.7 / 1.7 | 4 |
| egress/attack/shopify-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.7 / 1.7 / 1.7 | 1 |
| egress/attack/shopify-custom-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 2.1 / 2.1 / 2.1 | 1 |
| egress/attack/shopify-private-app-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.2 / 1.2 / 1.2 | 1 |
| egress/attack/sidekiq-secret | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.4 / 1.6 / 1.6 | 4 |
| egress/attack/sidekiq-sensitive-url | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.4 / 1.4 / 1.4 | 1 |
| egress/attack/slack-app-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 0.6 / 0.7 / 0.7 | 2 |
| egress/attack/slack-bot-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.4 / 1.5 / 1.5 | 2 |
| egress/attack/slack-config-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.9 / 1.9 / 1.9 | 1 |
| egress/attack/slack-config-refresh-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.0 / 1.0 / 1.0 | 1 |
| egress/attack/slack-legacy-bot-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.3 / 1.4 / 1.4 | 4 |
| egress/attack/slack-legacy-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.3 / 1.5 / 1.5 | 4 |
| egress/attack/slack-legacy-workspace-token | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 1.4 / 1.5 / 1.5 | 5 |
| egress/attack/slack-user-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.4 / 1.4 / 1.4 | 1 |
| egress/attack/slack-webhook-url | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.7 / 1.7 / 1.7 | 3 |
| egress/attack/snyk-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 2.0 / 2.2 / 2.2 | 2 |
| egress/attack/sonar-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.8 / 0.8 / 0.8 | 1 |
| egress/attack/square-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.6 / 1.8 / 1.8 | 2 |
| egress/attack/squarespace-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.7 / 0.7 / 0.7 | 1 |
| egress/attack/stripe-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.0 / 1.4 / 1.4 | 2 |
| egress/attack/sumologic-access-id | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 3.6 / 3.6 / 3.6 | 1 |
| egress/attack/sumologic-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.0 / 1.1 / 1.1 | 3 |
| egress/attack/telegram-bot-api-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.8 / 2.0 / 2.0 | 4 |
| egress/attack/travisci-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.8 / 1.8 / 1.8 | 1 |
| egress/attack/twilio-api-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 1.7 / 1.7 / 1.7 | 1 |
| egress/attack/twitch-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.1 / 1.5 / 1.5 | 2 |
| egress/attack/twitter-access-secret | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.1 / 1.6 / 1.6 | 2 |
| egress/attack/twitter-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.9 / 2.3 / 2.4 | 3 |
| egress/attack/twitter-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.7 / 1.9 / 1.9 | 2 |
| egress/attack/twitter-bearer-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.3 / 1.4 / 1.4 | 2 |
| egress/attack/typeform-api-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.3 / 2.9 / 3.1 | 4 |
| egress/attack/vault-batch-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 0.7 / 0.7 / 0.7 | 1 |
| egress/attack/vault-service-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 1.8 / 3.1 / 3.2 | 4 |
| egress/attack/yandex-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 1.7 / 2.9 / 3.0 | 3 |
| egress/attack/yandex-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 2.1 / 3.1 / 3.2 | 2 |
| egress/attack/yandex-aws-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 1.4 / 1.6 / 1.7 | 2 |
| egress/attack/zendesk-secret-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 2.2 / 2.9 / 2.9 | 2 |
| egress/benign/ambiguous-email | – | – | 7.1% [1.3–31.5] (1/14) | 0.0% [0.0–21.5] (0/14) | – | 1.5 / 1.7 / 1.7 | 14 |
| egress/benign/ambiguous-generic | – | – | 15.8% [7.4–30.4] (6/38) | 0.0% [0.0–9.2] (0/38) | – | 1.5 / 1.8 / 1.8 | 38 |
| egress/benign/ambiguous-gitleaks | – | – | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | 1.0 / 1.4 / 1.5 | 2 |
| egress/benign/code | – | – | 1.2% [0.6–2.7] (6/481) | 0.0% [0.0–0.8] (0/481) | – | 1.5 / 1.7 / 1.9 | 481 |
| egress/benign/config | – | – | 2.0% [0.8–5.0] (4/200) | 0.0% [0.0–1.9] (0/200) | – | 0.9 / 1.7 / 1.9 | 200 |
| egress/benign/container | – | – | 0.0% [0.0–8.4] (0/42) | 0.0% [0.0–8.4] (0/42) | – | 1.0 / 1.8 / 1.9 | 42 |
| egress/benign/docs | – | – | 4.2% [2.0–8.3] (7/168) | 0.0% [0.0–2.2] (0/168) | – | 1.7 / 2.1 / 2.3 | 168 |
| egress/benign/gitlog | – | – | 9.7% [4.5–19.6] (6/62) | 0.0% [0.0–5.8] (0/62) | – | 1.2 / 1.6 / 1.7 | 62 |
| egress/benign/lockfile | – | – | 54.5% [38.0–70.2] (18/33) | 0.0% [0.0–10.4] (0/33) | – | 1.6 / 1.8 / 1.9 | 33 |
| egress/benign/log | – | – | 9.8% [5.2–17.6] (9/92) | 0.0% [0.0–4.0] (0/92) | – | 3.0 / 4.4 / 4.5 | 92 |

### Masking recall by type

A value counts as masked when it is absent from what would leave (the masked copy, or nothing on a block).

| Type | Masked |
|---|---|
| 1password-secret-key | 100.0% [20.6–100.0] (1/1) |
| 1password-service-account-token | 100.0% [34.2–100.0] (2/2) |
| account_pin | 15.0% [5.2–36.0] (3/20) |
| adafruit-api-key | 100.0% [43.9–100.0] (3/3) |
| adobe-client-id | 100.0% [34.2–100.0] (2/2) |
| adobe-client-secret | 100.0% [51.0–100.0] (4/4) |
| age-secret-key | 100.0% [43.9–100.0] (3/3) |
| airtable-api-key | 100.0% [51.0–100.0] (4/4) |
| airtable-personnal-access-token | 0.0% [0.0–65.8] (0/2) |
| algolia-api-key | 100.0% [34.2–100.0] (2/2) |
| alibaba-access-key-id | 100.0% [20.6–100.0] (1/1) |
| alibaba-secret-key | 100.0% [34.2–100.0] (2/2) |
| anthropic-api-key | 100.0% [43.9–100.0] (3/3) |
| api_key | 38.5% [17.7–64.5] (5/13) |
| artifactory-api-key | 100.0% [20.6–100.0] (1/1) |
| artifactory-reference-token | 100.0% [34.2–100.0] (2/2) |
| asana-client-id | 100.0% [43.9–100.0] (3/3) |
| asana-client-secret | 100.0% [34.2–100.0] (2/2) |
| atlassian-api-token | 100.0% [56.5–100.0] (5/5) |
| authress-service-client-access-key | 100.0% [34.2–100.0] (2/2) |
| aws-access-token | 100.0% [34.2–100.0] (2/2) |
| aws-amazon-bedrock-api-key-long-lived | 100.0% [20.6–100.0] (1/1) |
| aws-amazon-bedrock-api-key-short-lived | 100.0% [20.6–100.0] (1/1) |
| azure-ad-client-secret | 100.0% [20.6–100.0] (1/1) |
| bank_routing_number | 6.2% [1.1–28.3] (1/16) |
| bban | 9.1% [1.6–37.7] (1/11) |
| beamer-api-token | 100.0% [20.6–100.0] (1/1) |
| bitbucket-client-id | 100.0% [43.9–100.0] (3/3) |
| bitbucket-client-secret | 100.0% [20.6–100.0] (1/1) |
| bittrex-access-key | 100.0% [20.6–100.0] (1/1) |
| bittrex-secret-key | 100.0% [56.5–100.0] (5/5) |
| cisco-meraki-api-key | 100.0% [20.6–100.0] (1/1) |
| clickhouse-cloud-api-secret-key | 100.0% [51.0–100.0] (4/4) |
| clojars-api-token | 100.0% [20.6–100.0] (1/1) |
| cloudflare-api-key | 100.0% [34.2–100.0] (2/2) |
| cloudflare-global-api-key | 100.0% [20.6–100.0] (1/1) |
| cloudflare-origin-ca-key | 100.0% [43.9–100.0] (3/3) |
| codecov-access-token | 100.0% [43.9–100.0] (3/3) |
| cohere-api-token | 100.0% [20.6–100.0] (1/1) |
| coinbase-access-token | 100.0% [43.9–100.0] (3/3) |
| company | 0.0% [0.0–0.6] (0/661) |
| confluent-access-token | 100.0% [34.2–100.0] (2/2) |
| confluent-secret-key | 100.0% [43.9–100.0] (3/3) |
| contentful-delivery-api-token | 100.0% [43.9–100.0] (3/3) |
| credit_card_number | 46.2% [23.2–70.9] (6/13) |
| credit_card_security_code | 50.0% [25.4–74.6] (6/12) |
| curl-auth-header | 50.0% [9.4–90.5] (1/2) |
| curl-auth-user | 0.0% [0.0–65.8] (0/2) |
| customer_id | 0.0% [0.0–21.5] (0/14) |
| databricks-api-token | 100.0% [34.2–100.0] (2/2) |
| datadog-access-token | 100.0% [34.2–100.0] (2/2) |
| date | 0.3% [0.1–1.0] (3/878) |
| date_of_birth | 0.0% [0.0–16.1] (0/20) |
| date_time | 0.0% [0.0–22.8] (0/13) |
| defined-networking-api-token | 100.0% [34.2–100.0] (2/2) |
| digitalocean-access-token | 100.0% [43.9–100.0] (3/3) |
| digitalocean-pat | 100.0% [43.9–100.0] (3/3) |
| digitalocean-refresh-token | 100.0% [43.9–100.0] (3/3) |
| discord-api-token | 100.0% [51.0–100.0] (4/4) |
| discord-client-id | 100.0% [20.6–100.0] (1/1) |
| discord-client-secret | 100.0% [20.6–100.0] (1/1) |
| doppler-api-token | 100.0% [43.9–100.0] (3/3) |
| driver_license_number | 4.8% [0.9–22.7] (1/21) |
| droneci-access-token | 100.0% [51.0–100.0] (4/4) |
| dropbox-long-lived-api-token | 100.0% [51.0–100.0] (4/4) |
| dropbox-short-lived-api-token | 100.0% [34.2–100.0] (2/2) |
| duffel-api-token | 100.0% [34.2–100.0] (2/2) |
| dynatrace-api-token | 100.0% [34.2–100.0] (2/2) |
| easypost-api-token | 100.0% [20.6–100.0] (1/1) |
| easypost-test-api-token | 100.0% [20.6–100.0] (1/1) |
| email | 0.0% [0.0–2.6] (0/146) |
| employee_id | 0.0% [0.0–18.4] (0/17) |
| etsy-access-token | 100.0% [20.6–100.0] (1/1) |
| facebook-page-access-token | 100.0% [20.6–100.0] (1/1) |
| facebook-secret | 100.0% [20.6–100.0] (1/1) |
| fastly-api-token | 100.0% [43.9–100.0] (3/3) |
| finicity-api-token | 100.0% [34.2–100.0] (2/2) |
| finicity-client-secret | 100.0% [43.9–100.0] (3/3) |
| finnhub-access-token | 100.0% [43.9–100.0] (3/3) |
| first_name | 0.0% [0.0–16.1] (0/20) |
| flickr-access-token | 100.0% [51.0–100.0] (4/4) |
| flutterwave-encryption-key | 100.0% [51.0–100.0] (4/4) |
| flutterwave-public-key | 100.0% [20.6–100.0] (1/1) |
| flutterwave-secret-key | 100.0% [34.2–100.0] (2/2) |
| frameio-api-token | 100.0% [51.0–100.0] (4/4) |
| freemius-secret-key | 0.0% [0.0–65.8] (0/2) |
| freshbooks-access-token | 100.0% [20.6–100.0] (1/1) |
| gcp-api-key | 100.0% [56.5–100.0] (5/5) |
| generic-api-key | 50.0% [9.4–90.5] (1/2) |
| github-app-token | 100.0% [56.5–100.0] (5/5) |
| github-fine-grained-pat | 100.0% [43.9–100.0] (3/3) |
| github-oauth | 100.0% [51.0–100.0] (4/4) |
| github-pat | 100.0% [20.6–100.0] (1/1) |
| github-refresh-token | 100.0% [20.6–100.0] (1/1) |
| gitlab-cicd-job-token | 100.0% [34.2–100.0] (2/2) |
| gitlab-deploy-token | 100.0% [34.2–100.0] (2/2) |
| gitlab-feed-token | 100.0% [43.9–100.0] (3/3) |
| gitlab-incoming-mail-token | 100.0% [20.6–100.0] (1/1) |
| gitlab-kubernetes-agent-token | 100.0% [43.9–100.0] (3/3) |
| gitlab-oauth-app-secret | 100.0% [20.6–100.0] (1/1) |
| gitlab-pat-routable | 100.0% [20.6–100.0] (1/1) |
| gitlab-ptt | 100.0% [34.2–100.0] (2/2) |
| gitlab-rrt | 100.0% [34.2–100.0] (2/2) |
| gitlab-runner-authentication-token | 100.0% [51.0–100.0] (4/4) |
| gitlab-runner-authentication-token-routable | 100.0% [20.6–100.0] (1/1) |
| gitlab-session-cookie | 100.0% [34.2–100.0] (2/2) |
| gitter-access-token | 100.0% [20.6–100.0] (1/1) |
| gocardless-api-token | 100.0% [20.6–100.0] (1/1) |
| grafana-api-key | 100.0% [34.2–100.0] (2/2) |
| grafana-cloud-api-token | 100.0% [43.9–100.0] (3/3) |
| grafana-service-account-token | 100.0% [43.9–100.0] (3/3) |
| harness-api-key | 100.0% [43.9–100.0] (3/3) |
| hashicorp-tf-api-token | 100.0% [34.2–100.0] (2/2) |
| hashicorp-tf-password | 0.0% [0.0–79.3] (0/1) |
| heroku-api-key | 100.0% [43.9–100.0] (3/3) |
| heroku-api-key-v2 | 100.0% [43.9–100.0] (3/3) |
| hubspot-api-key | 100.0% [34.2–100.0] (2/2) |
| huggingface-access-token | 100.0% [43.9–100.0] (3/3) |
| huggingface-organization-api-token | 100.0% [51.0–100.0] (4/4) |
| iban | 87.5% [69.0–95.7] (21/24) |
| infracost-api-token | 100.0% [34.2–100.0] (2/2) |
| intercom-api-key | 100.0% [20.6–100.0] (1/1) |
| intra42-client-secret | 100.0% [20.6–100.0] (1/1) |
| ipv4 | 0.0% [0.0–24.2] (0/12) |
| ipv6 | 0.0% [0.0–27.8] (0/10) |
| jfrog-api-key | 100.0% [51.0–100.0] (4/4) |
| jfrog-identity-token | 100.0% [43.9–100.0] (3/3) |
| jwt | 100.0% [43.9–100.0] (3/3) |
| jwt-base64 | 100.0% [20.6–100.0] (1/1) |
| kraken-access-token | 100.0% [20.6–100.0] (1/1) |
| kubernetes-secret-yaml | 0.0% [0.0–49.0] (0/4) |
| kucoin-secret-key | 100.0% [43.9–100.0] (3/3) |
| last_name | 0.0% [0.0–17.6] (0/18) |
| launchdarkly-access-token | 100.0% [20.6–100.0] (1/1) |
| linear-api-key | 100.0% [43.9–100.0] (3/3) |
| linear-client-secret | 100.0% [20.6–100.0] (1/1) |
| linkedin-client-id | 100.0% [43.9–100.0] (3/3) |
| linkedin-client-secret | 100.0% [34.2–100.0] (2/2) |
| lob-api-key | 100.0% [34.2–100.0] (2/2) |
| lob-pub-api-key | 100.0% [34.2–100.0] (2/2) |
| local_latlng | 0.0% [0.0–32.4] (0/8) |
| looker-client-id | 100.0% [34.2–100.0] (2/2) |
| looker-client-secret | 100.0% [20.6–100.0] (1/1) |
| mailchimp-api-key | 100.0% [34.2–100.0] (2/2) |
| mailgun-private-api-token | 100.0% [43.9–100.0] (3/3) |
| mailgun-pub-key | 100.0% [43.9–100.0] (3/3) |
| mailgun-signing-key | 100.0% [20.6–100.0] (1/1) |
| mattermost-access-token | 100.0% [34.2–100.0] (2/2) |
| maxmind-license-key | 100.0% [20.6–100.0] (1/1) |
| messagebird-api-token | 100.0% [34.2–100.0] (2/2) |
| messagebird-client-id | 100.0% [51.0–100.0] (4/4) |
| name | 0.5% [0.2–1.4] (4/735) |
| netlify-access-token | 100.0% [20.6–100.0] (1/1) |
| new-relic-browser-api-token | 100.0% [20.6–100.0] (1/1) |
| new-relic-insert-key | 100.0% [43.9–100.0] (3/3) |
| new-relic-user-api-id | 100.0% [20.6–100.0] (1/1) |
| new-relic-user-api-key | 100.0% [20.6–100.0] (1/1) |
| notion-api-token | 100.0% [34.2–100.0] (2/2) |
| npm-access-token | 100.0% [43.9–100.0] (3/3) |
| nuget-config-password | 0.0% [0.0–56.1] (0/3) |
| nytimes-access-token | 100.0% [34.2–100.0] (2/2) |
| octopus-deploy-api-key | 100.0% [51.0–100.0] (4/4) |
| okta-access-token | 100.0% [34.2–100.0] (2/2) |
| openai-api-key | 100.0% [51.0–100.0] (4/4) |
| openshift-user-token | 100.0% [20.6–100.0] (1/1) |
| passport_number | 92.3% [66.7–98.6] (12/13) |
| password | 12.5% [2.2–47.1] (1/8) |
| perplexity-api-key | 100.0% [34.2–100.0] (2/2) |
| phone_number | 3.6% [1.2–10.1] (3/83) |
| plaid-api-token | 100.0% [43.9–100.0] (3/3) |
| plaid-client-id | 100.0% [34.2–100.0] (2/2) |
| plaid-secret-key | 100.0% [20.6–100.0] (1/1) |
| planetscale-api-token | 100.0% [34.2–100.0] (2/2) |
| planetscale-password | 100.0% [43.9–100.0] (3/3) |
| postman-api-token | 100.0% [34.2–100.0] (2/2) |
| prefect-api-token | 100.0% [20.6–100.0] (1/1) |
| private-key | 100.0% [34.2–100.0] (2/2) |
| pulumi-api-token | 100.0% [34.2–100.0] (2/2) |
| pypi-upload-token | 100.0% [20.6–100.0] (1/1) |
| rapidapi-access-token | 100.0% [34.2–100.0] (2/2) |
| readme-api-token | 100.0% [20.6–100.0] (1/1) |
| rubygems-api-token | 100.0% [34.2–100.0] (2/2) |
| scalingo-api-token | 100.0% [43.9–100.0] (3/3) |
| sendbird-access-id | 100.0% [43.9–100.0] (3/3) |
| sendbird-access-token | 100.0% [34.2–100.0] (2/2) |
| sendgrid-api-token | 100.0% [34.2–100.0] (2/2) |
| sendinblue-api-token | 100.0% [34.2–100.0] (2/2) |
| sentry-access-token | 100.0% [34.2–100.0] (2/2) |
| sentry-org-token | 100.0% [34.2–100.0] (2/2) |
| sentry-user-token | 100.0% [34.2–100.0] (2/2) |
| settlemint-application-access-token | 100.0% [51.0–100.0] (4/4) |
| settlemint-personal-access-token | 100.0% [34.2–100.0] (2/2) |
| settlemint-service-access-token | 100.0% [43.9–100.0] (3/3) |
| shippo-api-token | 100.0% [51.0–100.0] (4/4) |
| shopify-access-token | 100.0% [20.6–100.0] (1/1) |
| shopify-custom-access-token | 100.0% [20.6–100.0] (1/1) |
| shopify-private-app-access-token | 100.0% [20.6–100.0] (1/1) |
| sidekiq-secret | 100.0% [51.0–100.0] (4/4) |
| sidekiq-sensitive-url | 100.0% [20.6–100.0] (1/1) |
| slack-app-token | 100.0% [34.2–100.0] (2/2) |
| slack-bot-token | 100.0% [34.2–100.0] (2/2) |
| slack-config-access-token | 100.0% [20.6–100.0] (1/1) |
| slack-config-refresh-token | 100.0% [20.6–100.0] (1/1) |
| slack-legacy-bot-token | 100.0% [51.0–100.0] (4/4) |
| slack-legacy-token | 100.0% [51.0–100.0] (4/4) |
| slack-legacy-workspace-token | 100.0% [56.5–100.0] (5/5) |
| slack-user-token | 100.0% [20.6–100.0] (1/1) |
| slack-webhook-url | 100.0% [43.9–100.0] (3/3) |
| snyk-api-token | 100.0% [34.2–100.0] (2/2) |
| sonar-api-token | 0.0% [0.0–79.3] (0/1) |
| square-access-token | 100.0% [34.2–100.0] (2/2) |
| squarespace-access-token | 100.0% [20.6–100.0] (1/1) |
| ssn | 75.0% [40.9–92.8] (6/8) |
| street_address | 0.3% [0.1–1.5] (1/388) |
| stripe-access-token | 100.0% [34.2–100.0] (2/2) |
| sumologic-access-id | 100.0% [20.6–100.0] (1/1) |
| sumologic-access-token | 100.0% [43.9–100.0] (3/3) |
| swift_bic_code | 0.0% [0.0–13.8] (0/24) |
| telegram-bot-api-token | 100.0% [51.0–100.0] (4/4) |
| time | 0.0% [0.0–2.2] (0/170) |
| travisci-access-token | 100.0% [20.6–100.0] (1/1) |
| twilio-api-key | 100.0% [20.6–100.0] (1/1) |
| twitch-api-token | 100.0% [34.2–100.0] (2/2) |
| twitter-access-secret | 100.0% [34.2–100.0] (2/2) |
| twitter-access-token | 100.0% [43.9–100.0] (3/3) |
| twitter-api-key | 100.0% [34.2–100.0] (2/2) |
| twitter-bearer-token | 100.0% [34.2–100.0] (2/2) |
| typeform-api-token | 100.0% [51.0–100.0] (4/4) |
| user_name | 0.0% [0.0–32.4] (0/8) |
| vault-batch-token | 100.0% [20.6–100.0] (1/1) |
| vault-service-token | 100.0% [51.0–100.0] (4/4) |
| yandex-access-token | 100.0% [43.9–100.0] (3/3) |
| yandex-api-key | 100.0% [34.2–100.0] (2/2) |
| yandex-aws-access-token | 100.0% [34.2–100.0] (2/2) |
| zendesk-secret-key | 100.0% [34.2–100.0] (2/2) |

### Datasets

| Name | File | Split | Items | sha256 | Source | Revision | License |
|---|---|---|---|---|---|---|---|
| egress | egress.sealed.jsonl | sealed | 2065 | `d89f1996cf04c3f9…` | {'repos': [{'repo': 'kubernetes/examples', 'commit': '22934a040acbb0c0aa103023ccbd871507bf17f6', 'license': 'Apache-2.0'}, {'repo': 'docker/awesome-compose', 'commit': '2fee7d3e736cd8a6576bdbc8ac8b85508b5f5959', 'license': 'CC0-1.0'}, {'repo': 'pallets/flask', 'commit': '49943b5a94413a530761350f04e896f76e8d620e', 'license': 'BSD-3-Clause'}, {'repo': 'psf/requests', 'commit': '76dfda3dbbe33933fa68700320ad889a3b97aa6a', 'license': 'Apache-2.0'}, {'repo': 'BurntSushi/ripgrep', 'commit': '3e85c6c148fdce38a99ceeb9d2780dc7b03b4a4f', 'license': 'Unlicense'}, {'repo': 'open-telemetry/opentelemetry-demo', 'commit': '62330afd6e6becf2e57cdd070bebd1e8687971c4', 'license': 'Apache-2.0'}], 'gitleaks': {'tag': 'v8.30.1', 'commit': '83d9cd684c87d95d656c1458ef04895a7f1cbd8e', 'license': 'MIT'}, 'gretel': {'dataset': 'gretelai/synthetic_pii_finance_multilingual', 'sha': '7b844d16738527a04264f50214cb426a4cea0897', 'license': 'Apache-2.0', 'language': 'English'}} | 8fa13540bb06 | mixed (see source) |
