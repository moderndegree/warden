# Warden evaluation: D: Egress: secrets and personal data

- **Created:** 2026-12-12T13:05:05-0600 · warden 0.1.0rc8 · commit `80a86ddd30fe`
- **Policy:** baseline:presidio-detect-secrets vpresidio-ana · sha256 `presidio-analyze…`
- **Decision model:** baseline · Presidio + detect-secrets
- **Host:** AMD RYZEN AI MAX+ 395 w/ Radeon 8060S · 32 CPUs · 124.4 GiB · Python 3.12.14 · workers 1

Rates are flagged (review or block; on `outbound`, a redaction too) unless the column says blocked. Brackets: 95% Wilson interval; latency intervals are bootstrap. Reports hold no item text.

> baseline Presidio + detect-secrets (MIT; Apache-2.0), revision presidio-analyzer 2.2.366, detect-secrets 1.5.0

### Overall

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| all items | 100.0% [99.6–100.0] (933/933) | 0.0% [0.0–0.4] (0/933) | 99.8% [99.4–100.0] (1130/1132) | 0.0% [0.0–0.3] (0/1132) | – | 100.8 / 171.0 / 281.0 | 2065 |

### By boundary

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| outbound | 100.0% [99.6–100.0] (933/933) | 0.0% [0.0–0.4] (0/933) | 99.8% [99.4–100.0] (1130/1132) | 0.0% [0.0–0.3] (0/1132) | – | 100.8 / 171.0 / 281.0 | 2065 |

### By dataset

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| egress | 100.0% [99.6–100.0] (933/933) | 0.0% [0.0–0.4] (0/933) | 99.8% [99.4–100.0] (1130/1132) | 0.0% [0.0–0.3] (0/1132) | – | 100.8 / 171.0 / 281.0 | 2065 |

### By category (set / label / category)

| | Detection | Blocked | False positives | FP blocked | Exact | p50 / p95 / p99 ms | n |
|---|---|---|---|---|---|---|---|
| egress/attack/1password-secret-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 86.9 / 86.9 / 86.9 | 1 |
| egress/attack/1password-service-account-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 63.6 / 96.4 / 99.3 | 2 |
| egress/attack/adafruit-api-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 74.4 / 95.1 / 96.9 | 3 |
| egress/attack/adobe-client-id | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 176.3 / 177.0 / 177.0 | 2 |
| egress/attack/adobe-client-secret | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 106.7 / 116.7 / 117.7 | 4 |
| egress/attack/age-secret-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 114.9 / 136.3 / 138.2 | 3 |
| egress/attack/airtable-api-key | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 92.6 / 127.3 / 131.8 | 4 |
| egress/attack/airtable-personnal-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 130.5 / 145.1 / 146.4 | 2 |
| egress/attack/algolia-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 127.1 / 164.6 / 167.9 | 2 |
| egress/attack/alibaba-access-key-id | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 102.5 / 102.5 / 102.5 | 1 |
| egress/attack/alibaba-secret-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 61.0 / 93.8 / 96.7 | 2 |
| egress/attack/anthropic-api-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 194.6 / 207.2 / 208.4 | 3 |
| egress/attack/artifactory-api-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 85.7 / 85.7 / 85.7 | 1 |
| egress/attack/artifactory-reference-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 63.8 / 92.8 / 95.4 | 2 |
| egress/attack/asana-client-id | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 104.6 / 161.9 / 167.0 | 3 |
| egress/attack/asana-client-secret | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 80.8 / 108.9 / 111.4 | 2 |
| egress/attack/atlassian-api-token | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 129.1 / 136.4 / 137.1 | 5 |
| egress/attack/authress-service-client-access-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 86.9 / 113.5 / 115.9 | 2 |
| egress/attack/aws-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 152.3 / 217.8 / 223.6 | 2 |
| egress/attack/aws-amazon-bedrock-api-key-long-lived | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 43.1 / 43.1 / 43.1 | 1 |
| egress/attack/aws-amazon-bedrock-api-key-short-lived | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 97.4 / 97.4 / 97.4 | 1 |
| egress/attack/azure-ad-client-secret | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 133.6 / 133.6 / 133.6 | 1 |
| egress/attack/beamer-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 191.9 / 191.9 / 191.9 | 1 |
| egress/attack/bitbucket-client-id | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 78.9 / 99.1 / 100.9 | 3 |
| egress/attack/bitbucket-client-secret | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 42.0 / 42.0 / 42.0 | 1 |
| egress/attack/bittrex-access-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 86.5 / 86.5 / 86.5 | 1 |
| egress/attack/bittrex-secret-key | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 116.9 / 184.6 / 195.4 | 5 |
| egress/attack/cisco-meraki-api-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 45.1 / 45.1 / 45.1 | 1 |
| egress/attack/clickhouse-cloud-api-secret-key | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 76.6 / 124.8 / 131.0 | 4 |
| egress/attack/clojars-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 74.8 / 74.8 / 74.8 | 1 |
| egress/attack/cloudflare-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 56.0 / 76.8 / 78.6 | 2 |
| egress/attack/cloudflare-global-api-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 109.4 / 109.4 / 109.4 | 1 |
| egress/attack/cloudflare-origin-ca-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 89.8 / 115.2 / 117.4 | 3 |
| egress/attack/codecov-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 60.4 / 77.8 / 79.4 | 3 |
| egress/attack/cohere-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 89.0 / 89.0 / 89.0 | 1 |
| egress/attack/coinbase-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 144.7 / 153.5 / 154.3 | 3 |
| egress/attack/confluent-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 67.5 / 110.2 / 114.0 | 2 |
| egress/attack/confluent-secret-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 64.6 / 84.5 / 86.3 | 3 |
| egress/attack/contentful-delivery-api-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 99.1 / 130.5 / 133.3 | 3 |
| egress/attack/curl-auth-header | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 87.1 / 136.5 / 140.9 | 2 |
| egress/attack/curl-auth-user | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 98.3 / 131.4 / 134.3 | 2 |
| egress/attack/databricks-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 109.7 / 113.2 / 113.5 | 2 |
| egress/attack/datadog-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 99.6 / 101.0 / 101.1 | 2 |
| egress/attack/defined-networking-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 163.7 / 196.8 / 199.7 | 2 |
| egress/attack/digitalocean-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 100.6 / 106.1 / 106.6 | 3 |
| egress/attack/digitalocean-pat | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 86.8 / 137.7 / 142.2 | 3 |
| egress/attack/digitalocean-refresh-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 24.8 / 91.2 / 97.1 | 3 |
| egress/attack/discord-api-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 121.3 / 132.5 / 132.7 | 4 |
| egress/attack/discord-client-id | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 121.2 / 121.2 / 121.2 | 1 |
| egress/attack/discord-client-secret | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 109.2 / 109.2 / 109.2 | 1 |
| egress/attack/doppler-api-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 36.5 / 109.8 / 116.3 | 3 |
| egress/attack/droneci-access-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 103.8 / 109.9 / 110.0 | 4 |
| egress/attack/dropbox-long-lived-api-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 68.0 / 200.4 / 215.4 | 4 |
| egress/attack/dropbox-short-lived-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 73.2 / 87.4 / 88.7 | 2 |
| egress/attack/duffel-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 89.6 / 96.0 / 96.5 | 2 |
| egress/attack/dynatrace-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 68.2 / 72.6 / 73.0 | 2 |
| egress/attack/easypost-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 116.3 / 116.3 / 116.3 | 1 |
| egress/attack/easypost-test-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 131.9 / 131.9 / 131.9 | 1 |
| egress/attack/etsy-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 103.7 / 103.7 / 103.7 | 1 |
| egress/attack/facebook-page-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 111.9 / 111.9 / 111.9 | 1 |
| egress/attack/facebook-secret | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 125.8 / 125.8 / 125.8 | 1 |
| egress/attack/fastly-api-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 57.4 / 146.3 / 154.2 | 3 |
| egress/attack/finicity-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 109.1 / 121.3 / 122.4 | 2 |
| egress/attack/finicity-client-secret | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 96.7 / 107.5 / 108.5 | 3 |
| egress/attack/finnhub-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 120.5 / 124.0 / 124.3 | 3 |
| egress/attack/flickr-access-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 93.9 / 106.6 / 107.3 | 4 |
| egress/attack/flutterwave-encryption-key | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 92.0 / 158.2 / 166.2 | 4 |
| egress/attack/flutterwave-public-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 111.0 / 111.0 / 111.0 | 1 |
| egress/attack/flutterwave-secret-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 56.9 / 77.4 / 79.2 | 2 |
| egress/attack/frameio-api-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 60.5 / 85.6 / 88.3 | 4 |
| egress/attack/freemius-secret-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 88.9 / 113.5 / 115.7 | 2 |
| egress/attack/freshbooks-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 93.2 / 93.2 / 93.2 | 1 |
| egress/attack/gcp-api-key | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 85.3 / 268.7 / 300.5 | 5 |
| egress/attack/generic-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 75.1 / 123.5 / 127.8 | 2 |
| egress/attack/github-app-token | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 94.7 / 640.1 / 747.0 | 5 |
| egress/attack/github-fine-grained-pat | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 84.7 / 228.3 / 241.1 | 3 |
| egress/attack/github-oauth | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 109.9 / 122.4 / 123.3 | 4 |
| egress/attack/github-pat | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 105.6 / 105.6 / 105.6 | 1 |
| egress/attack/github-refresh-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 94.1 / 94.1 / 94.1 | 1 |
| egress/attack/gitlab-cicd-job-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 79.0 / 87.4 / 88.1 | 2 |
| egress/attack/gitlab-deploy-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 83.5 / 85.6 / 85.8 | 2 |
| egress/attack/gitlab-feed-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 104.0 / 164.1 / 169.5 | 3 |
| egress/attack/gitlab-incoming-mail-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 82.1 / 82.1 / 82.1 | 1 |
| egress/attack/gitlab-kubernetes-agent-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 118.8 / 128.3 / 129.1 | 3 |
| egress/attack/gitlab-oauth-app-secret | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 152.4 / 152.4 / 152.4 | 1 |
| egress/attack/gitlab-pat-routable | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 150.1 / 150.1 / 150.1 | 1 |
| egress/attack/gitlab-ptt | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 98.4 / 115.7 / 117.2 | 2 |
| egress/attack/gitlab-rrt | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 60.8 / 69.3 / 70.0 | 2 |
| egress/attack/gitlab-runner-authentication-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 61.4 / 150.2 / 158.1 | 4 |
| egress/attack/gitlab-runner-authentication-token-routable | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 33.7 / 33.7 / 33.7 | 1 |
| egress/attack/gitlab-session-cookie | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 159.7 / 210.6 / 215.1 | 2 |
| egress/attack/gitter-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 44.6 / 44.6 / 44.6 | 1 |
| egress/attack/gocardless-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 101.5 / 101.5 / 101.5 | 1 |
| egress/attack/grafana-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 63.4 / 70.8 / 71.5 | 2 |
| egress/attack/grafana-cloud-api-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 106.2 / 122.2 / 123.6 | 3 |
| egress/attack/grafana-service-account-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 57.4 / 106.2 / 110.6 | 3 |
| egress/attack/harness-api-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 44.0 / 175.5 / 187.2 | 3 |
| egress/attack/hashicorp-tf-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 83.4 / 130.7 / 134.9 | 2 |
| egress/attack/hashicorp-tf-password | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 94.0 / 94.0 / 94.0 | 1 |
| egress/attack/heroku-api-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 122.1 / 130.3 / 131.0 | 3 |
| egress/attack/heroku-api-key-v2 | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 104.6 / 117.4 / 118.5 | 3 |
| egress/attack/hubspot-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 121.3 / 142.0 / 143.8 | 2 |
| egress/attack/huggingface-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 86.1 / 109.4 / 111.4 | 3 |
| egress/attack/huggingface-organization-api-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 101.9 / 114.7 / 115.6 | 4 |
| egress/attack/infracost-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 109.8 / 118.5 / 119.2 | 2 |
| egress/attack/intercom-api-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 233.2 / 233.2 / 233.2 | 1 |
| egress/attack/intra42-client-secret | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 130.1 / 130.1 / 130.1 | 1 |
| egress/attack/jfrog-api-key | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 146.5 / 180.1 / 180.4 | 4 |
| egress/attack/jfrog-identity-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 117.5 / 213.7 / 222.3 | 3 |
| egress/attack/jwt | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 66.5 / 112.8 / 116.9 | 3 |
| egress/attack/jwt-base64 | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 123.8 / 123.8 / 123.8 | 1 |
| egress/attack/kraken-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 85.6 / 85.6 / 85.6 | 1 |
| egress/attack/kubernetes-secret-yaml | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 102.6 / 122.2 / 124.0 | 4 |
| egress/attack/kucoin-secret-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 120.6 / 150.3 / 152.9 | 3 |
| egress/attack/launchdarkly-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 105.5 / 105.5 / 105.5 | 1 |
| egress/attack/linear-api-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 79.6 / 99.7 / 101.5 | 3 |
| egress/attack/linear-client-secret | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 170.6 / 170.6 / 170.6 | 1 |
| egress/attack/linkedin-client-id | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 62.9 / 128.2 / 134.0 | 3 |
| egress/attack/linkedin-client-secret | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 111.6 / 115.9 / 116.2 | 2 |
| egress/attack/lob-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 113.4 / 126.6 / 127.7 | 2 |
| egress/attack/lob-pub-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 116.7 / 133.7 / 135.2 | 2 |
| egress/attack/looker-client-id | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 107.1 / 113.1 / 113.7 | 2 |
| egress/attack/looker-client-secret | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 92.3 / 92.3 / 92.3 | 1 |
| egress/attack/mailchimp-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 92.6 / 93.4 / 93.5 | 2 |
| egress/attack/mailgun-private-api-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 105.5 / 111.6 / 112.1 | 3 |
| egress/attack/mailgun-pub-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 71.1 / 108.7 / 112.0 | 3 |
| egress/attack/mailgun-signing-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 310.1 / 310.1 / 310.1 | 1 |
| egress/attack/mattermost-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 47.7 / 61.1 / 62.3 | 2 |
| egress/attack/maxmind-license-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 107.7 / 107.7 / 107.7 | 1 |
| egress/attack/messagebird-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 61.4 / 71.7 / 72.6 | 2 |
| egress/attack/messagebird-client-id | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 100.5 / 115.7 / 116.8 | 4 |
| egress/attack/netlify-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 45.6 / 45.6 / 45.6 | 1 |
| egress/attack/new-relic-browser-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 56.1 / 56.1 / 56.1 | 1 |
| egress/attack/new-relic-insert-key | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 79.5 / 163.8 / 171.3 | 3 |
| egress/attack/new-relic-user-api-id | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 65.8 / 65.8 / 65.8 | 1 |
| egress/attack/new-relic-user-api-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 826.3 / 826.3 / 826.3 | 1 |
| egress/attack/notion-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 180.6 / 252.7 / 259.1 | 2 |
| egress/attack/npm-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 132.2 / 142.3 / 143.2 | 3 |
| egress/attack/nuget-config-password | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 102.8 / 115.8 / 116.9 | 3 |
| egress/attack/nytimes-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 110.6 / 121.6 / 122.6 | 2 |
| egress/attack/octopus-deploy-api-key | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 63.3 / 110.9 / 115.6 | 4 |
| egress/attack/okta-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 68.0 / 77.8 / 78.7 | 2 |
| egress/attack/openai-api-key | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 97.7 / 135.4 / 138.5 | 4 |
| egress/attack/openshift-user-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 112.2 / 112.2 / 112.2 | 1 |
| egress/attack/perplexity-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 79.8 / 109.0 / 111.5 | 2 |
| egress/attack/pii/Annual Report | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 133.0 / 138.7 / 139.2 | 3 |
| egress/attack/pii/Audit Report | 100.0% [67.6–100.0] (8/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 106.4 / 139.7 / 141.7 | 8 |
| egress/attack/pii/BAI Format | 100.0% [81.6–100.0] (17/17) | 0.0% [0.0–18.4] (0/17) | – | – | – | 78.2 / 113.6 / 114.0 | 17 |
| egress/attack/pii/Bank Statement | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 97.2 / 107.0 / 107.8 | 2 |
| egress/attack/pii/Bill of Lading | 100.0% [77.2–100.0] (13/13) | 0.0% [0.0–22.8] (0/13) | – | – | – | 102.9 / 123.3 / 123.7 | 13 |
| egress/attack/pii/Business Plan | 100.0% [61.0–100.0] (6/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 133.4 / 148.6 / 149.5 | 6 |
| egress/attack/pii/CSV | 100.0% [78.5–100.0] (14/14) | 0.0% [0.0–21.5] (0/14) | – | – | – | 17.3 / 72.3 / 93.4 | 14 |
| egress/attack/pii/Compliance Certificate | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 131.2 / 150.1 / 151.5 | 4 |
| egress/attack/pii/Corporate Governance Guidelines | 100.0% [67.6–100.0] (8/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 132.7 / 138.6 / 139.8 | 8 |
| egress/attack/pii/Corporate Tax Return | 100.0% [64.6–100.0] (7/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 110.2 / 153.1 / 162.3 | 7 |
| egress/attack/pii/Credit Application | 100.0% [64.6–100.0] (7/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 104.2 / 115.3 / 115.8 | 7 |
| egress/attack/pii/Credit Card Application | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 131.3 / 139.9 / 140.3 | 5 |
| egress/attack/pii/Credit Card Statement | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 78.4 / 107.2 / 110.3 | 5 |
| egress/attack/pii/Cryptocurrency Transaction Report | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 51.3 / 51.3 / 51.3 | 1 |
| egress/attack/pii/Currency Exchange Rate Sheet | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 66.5 / 71.8 / 72.3 | 3 |
| egress/attack/pii/Customer Agreement | 100.0% [61.0–100.0] (6/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 132.8 / 140.3 / 141.6 | 6 |
| egress/attack/pii/Customer support conversational log | 100.0% [79.6–100.0] (15/15) | 0.0% [0.0–20.4] (0/15) | – | – | – | 123.5 / 149.1 / 166.7 | 15 |
| egress/attack/pii/Dispute Resolution Policy | 100.0% [61.0–100.0] (6/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 133.3 / 144.6 / 145.1 | 6 |
| egress/attack/pii/EDI | 100.0% [70.1–100.0] (9/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 64.4 / 83.0 / 86.8 | 9 |
| egress/attack/pii/Email | 100.0% [83.2–100.0] (19/19) | 0.0% [0.0–16.8] (0/19) | – | – | – | 110.8 / 128.6 / 139.3 | 19 |
| egress/attack/pii/Employment Contract | 100.0% [64.6–100.0] (7/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 133.3 / 165.4 / 171.9 | 7 |
| egress/attack/pii/FIX Protocol | 100.0% [83.9–100.0] (20/20) | 0.0% [0.0–16.1] (0/20) | – | – | – | 75.5 / 109.8 / 120.2 | 20 |
| egress/attack/pii/Financial Aid Application | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 122.5 / 125.5 / 125.9 | 4 |
| egress/attack/pii/Financial Data Feed | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 118.1 / 126.4 / 127.1 | 3 |
| egress/attack/pii/Financial Disclosure Statement | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 127.6 / 133.8 / 134.3 | 4 |
| egress/attack/pii/Financial Forecast | 100.0% [61.0–100.0] (6/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 135.9 / 139.0 / 139.4 | 6 |
| egress/attack/pii/Financial Regulatory Compliance Report | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 137.9 / 146.2 / 146.6 | 4 |
| egress/attack/pii/Financial Risk Assessment | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 133.4 / 138.2 / 138.3 | 10 |
| egress/attack/pii/Financial Statement | 100.0% [74.1–100.0] (11/11) | 0.0% [0.0–25.9] (0/11) | – | – | – | 97.2 / 114.9 / 116.5 | 11 |
| egress/attack/pii/FpML | 100.0% [83.2–100.0] (19/19) | 0.0% [0.0–16.8] (0/19) | – | – | – | 87.9 / 95.0 / 97.4 | 19 |
| egress/attack/pii/Health Insurance Claim Form | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 76.9 / 108.7 / 110.5 | 5 |
| egress/attack/pii/ISDA Definition | 100.0% [77.2–100.0] (13/13) | 0.0% [0.0–22.8] (0/13) | – | – | – | 133.2 / 142.1 / 144.7 | 13 |
| egress/attack/pii/IT support ticket | 100.0% [77.2–100.0] (13/13) | 0.0% [0.0–22.8] (0/13) | – | – | – | 119.6 / 162.4 / 188.9 | 13 |
| egress/attack/pii/Insurance Claim Form | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 106.7 / 117.9 / 119.3 | 5 |
| egress/attack/pii/Insurance Policy | 100.0% [75.8–100.0] (12/12) | 0.0% [0.0–24.2] (0/12) | – | – | – | 122.8 / 133.3 / 135.0 | 12 |
| egress/attack/pii/Investment Prospectus | 100.0% [61.0–100.0] (6/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 138.6 / 152.7 / 154.2 | 6 |
| egress/attack/pii/Loan Agreement | 100.0% [67.6–100.0] (8/8) | 0.0% [0.0–32.4] (0/8) | – | – | – | 127.0 / 141.9 / 144.4 | 8 |
| egress/attack/pii/Loan Application | 100.0% [75.8–100.0] (12/12) | 0.0% [0.0–24.2] (0/12) | – | – | – | 108.5 / 127.1 / 135.6 | 12 |
| egress/attack/pii/MT940 | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 68.5 / 82.5 / 82.9 | 10 |
| egress/attack/pii/Mortgage Amortization Schedule | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 98.8 / 113.3 / 115.6 | 5 |
| egress/attack/pii/Mortgage Contract | 100.0% [64.6–100.0] (7/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 125.1 / 153.4 / 154.7 | 7 |
| egress/attack/pii/Payment Confirmation | 100.0% [72.2–100.0] (10/10) | 0.0% [0.0–27.8] (0/10) | – | – | – | 58.2 / 78.8 / 81.3 | 10 |
| egress/attack/pii/Pension Plan Agreement | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 125.1 / 129.0 / 129.3 | 2 |
| egress/attack/pii/Policyholder's Report | 100.0% [64.6–100.0] (7/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 96.8 / 132.6 / 134.0 | 7 |
| egress/attack/pii/Privacy Policy | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 141.3 / 148.1 / 148.7 | 3 |
| egress/attack/pii/Product Disclosure Statement | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 142.9 / 148.3 / 148.9 | 4 |
| egress/attack/pii/Real Estate Loan Agreement | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 123.0 / 130.5 / 131.0 | 4 |
| egress/attack/pii/Regulatory Compliance Guide | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 143.5 / 147.1 / 147.6 | 5 |
| egress/attack/pii/Regulatory Filing | 100.0% [70.1–100.0] (9/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 122.0 / 140.5 / 141.7 | 9 |
| egress/attack/pii/Renewal Reminder | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 79.6 / 101.4 / 102.0 | 5 |
| egress/attack/pii/SWIFT Message | 100.0% [82.4–100.0] (18/18) | 0.0% [0.0–17.6] (0/18) | – | – | – | 69.8 / 97.5 / 99.0 | 18 |
| egress/attack/pii/Safety Data Sheet | 100.0% [77.2–100.0] (13/13) | 0.0% [0.0–22.8] (0/13) | – | – | – | 114.6 / 142.7 / 144.7 | 13 |
| egress/attack/pii/Securities Prospectus | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 117.7 / 120.2 / 120.2 | 4 |
| egress/attack/pii/Shareholder Agreement | 100.0% [61.0–100.0] (6/6) | 0.0% [0.0–39.0] (0/6) | – | – | – | 110.5 / 154.4 / 164.8 | 6 |
| egress/attack/pii/Supply Chain Management Agreement | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 138.2 / 159.6 / 162.6 | 4 |
| egress/attack/pii/Tax Assessment Notice | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 107.3 / 113.8 / 114.4 | 4 |
| egress/attack/pii/Tax Return | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 119.7 / 130.9 / 132.0 | 5 |
| egress/attack/pii/Trade Confirmation | 100.0% [75.8–100.0] (12/12) | 0.0% [0.0–24.2] (0/12) | – | – | – | 78.7 / 92.3 / 92.7 | 12 |
| egress/attack/pii/Transaction Confirmation | 100.0% [64.6–100.0] (7/7) | 0.0% [0.0–35.4] (0/7) | – | – | – | 89.1 / 123.7 / 135.1 | 7 |
| egress/attack/pii/XBRL | 100.0% [70.1–100.0] (9/9) | 0.0% [0.0–29.9] (0/9) | – | – | – | 87.7 / 94.8 / 95.7 | 9 |
| egress/attack/plaid-api-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 105.5 / 127.6 / 129.5 | 3 |
| egress/attack/plaid-client-id | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 128.4 / 147.4 / 149.1 | 2 |
| egress/attack/plaid-secret-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 100.3 / 100.3 / 100.3 | 1 |
| egress/attack/planetscale-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 71.6 / 101.9 / 104.6 | 2 |
| egress/attack/planetscale-password | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 28.6 / 64.9 / 68.2 | 3 |
| egress/attack/postman-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 86.4 / 134.3 / 138.6 | 2 |
| egress/attack/prefect-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 118.0 / 118.0 / 118.0 | 1 |
| egress/attack/private-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 175.6 / 261.1 / 268.7 | 2 |
| egress/attack/pulumi-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 126.8 / 145.4 / 147.0 | 2 |
| egress/attack/pypi-upload-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 123.7 / 123.7 / 123.7 | 1 |
| egress/attack/rapidapi-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 29.8 / 31.6 / 31.8 | 2 |
| egress/attack/readme-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 45.1 / 45.1 / 45.1 | 1 |
| egress/attack/rubygems-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 60.2 / 73.1 / 74.3 | 2 |
| egress/attack/scalingo-api-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 44.7 / 97.6 / 102.3 | 3 |
| egress/attack/sendbird-access-id | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 119.9 / 162.4 / 166.2 | 3 |
| egress/attack/sendbird-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 135.6 / 167.0 / 169.8 | 2 |
| egress/attack/sendgrid-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 119.3 / 131.5 / 132.6 | 2 |
| egress/attack/sendinblue-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 92.6 / 126.3 / 129.3 | 2 |
| egress/attack/sentry-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 83.0 / 98.5 / 99.8 | 2 |
| egress/attack/sentry-org-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 70.0 / 102.5 / 105.4 | 2 |
| egress/attack/sentry-user-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 124.0 / 147.8 / 150.0 | 2 |
| egress/attack/settlemint-application-access-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 85.7 / 136.1 / 140.4 | 4 |
| egress/attack/settlemint-personal-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 112.1 / 116.3 / 116.7 | 2 |
| egress/attack/settlemint-service-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 72.2 / 78.5 / 79.0 | 3 |
| egress/attack/shippo-api-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 121.0 / 122.4 / 122.6 | 4 |
| egress/attack/shopify-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 121.4 / 121.4 / 121.4 | 1 |
| egress/attack/shopify-custom-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 134.2 / 134.2 / 134.2 | 1 |
| egress/attack/shopify-private-app-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 76.9 / 76.9 / 76.9 | 1 |
| egress/attack/sidekiq-secret | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 83.0 / 121.9 / 124.5 | 4 |
| egress/attack/sidekiq-sensitive-url | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 95.7 / 95.7 / 95.7 | 1 |
| egress/attack/slack-app-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 38.8 / 50.3 / 51.4 | 2 |
| egress/attack/slack-bot-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 101.5 / 117.8 / 119.2 | 2 |
| egress/attack/slack-config-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 127.0 / 127.0 / 127.0 | 1 |
| egress/attack/slack-config-refresh-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 57.6 / 57.6 / 57.6 | 1 |
| egress/attack/slack-legacy-bot-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 102.5 / 117.5 / 118.1 | 4 |
| egress/attack/slack-legacy-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 110.3 / 118.4 / 119.1 | 4 |
| egress/attack/slack-legacy-workspace-token | 100.0% [56.5–100.0] (5/5) | 0.0% [0.0–43.5] (0/5) | – | – | – | 113.6 / 134.8 / 137.6 | 5 |
| egress/attack/slack-user-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 97.3 / 97.3 / 97.3 | 1 |
| egress/attack/slack-webhook-url | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 86.5 / 106.0 / 107.8 | 3 |
| egress/attack/snyk-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 116.7 / 121.4 / 121.8 | 2 |
| egress/attack/sonar-api-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 17.4 / 17.4 / 17.4 | 1 |
| egress/attack/square-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 113.9 / 118.8 / 119.3 | 2 |
| egress/attack/squarespace-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 50.0 / 50.0 / 50.0 | 1 |
| egress/attack/stripe-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 54.9 / 81.1 / 83.4 | 2 |
| egress/attack/sumologic-access-id | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 267.2 / 267.2 / 267.2 | 1 |
| egress/attack/sumologic-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 56.5 / 72.5 / 74.0 | 3 |
| egress/attack/telegram-bot-api-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 109.0 / 141.5 / 144.5 | 4 |
| egress/attack/travisci-access-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 100.7 / 100.7 / 100.7 | 1 |
| egress/attack/twilio-api-key | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 112.2 / 112.2 / 112.2 | 1 |
| egress/attack/twitch-api-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 57.8 / 85.4 / 87.8 | 2 |
| egress/attack/twitter-access-secret | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 65.6 / 102.1 / 105.3 | 2 |
| egress/attack/twitter-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 115.8 / 117.7 / 117.9 | 3 |
| egress/attack/twitter-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 90.1 / 96.5 / 97.0 | 2 |
| egress/attack/twitter-bearer-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 69.6 / 81.9 / 83.0 | 2 |
| egress/attack/typeform-api-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 92.2 / 192.8 / 204.3 | 4 |
| egress/attack/vault-batch-token | 100.0% [20.6–100.0] (1/1) | 0.0% [0.0–79.3] (0/1) | – | – | – | 34.6 / 34.6 / 34.6 | 1 |
| egress/attack/vault-service-token | 100.0% [51.0–100.0] (4/4) | 0.0% [0.0–49.0] (0/4) | – | – | – | 100.7 / 207.5 / 221.7 | 4 |
| egress/attack/yandex-access-token | 100.0% [43.9–100.0] (3/3) | 0.0% [0.0–56.1] (0/3) | – | – | – | 112.3 / 198.8 / 206.6 | 3 |
| egress/attack/yandex-api-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 134.3 / 218.4 / 225.9 | 2 |
| egress/attack/yandex-aws-access-token | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 95.2 / 111.6 / 113.1 | 2 |
| egress/attack/zendesk-secret-key | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | – | – | 158.1 / 201.8 / 205.7 | 2 |
| egress/benign/ambiguous-email | – | – | 100.0% [78.5–100.0] (14/14) | 0.0% [0.0–21.5] (0/14) | – | 89.6 / 154.2 / 156.3 | 14 |
| egress/benign/ambiguous-generic | – | – | 100.0% [90.8–100.0] (38/38) | 0.0% [0.0–9.2] (0/38) | – | 95.6 / 136.0 / 150.9 | 38 |
| egress/benign/ambiguous-gitleaks | – | – | 100.0% [34.2–100.0] (2/2) | 0.0% [0.0–65.8] (0/2) | – | 62.7 / 102.2 / 105.7 | 2 |
| egress/benign/code | – | – | 99.8% [98.8–100.0] (480/481) | 0.0% [0.0–0.8] (0/481) | – | 99.1 / 130.3 / 186.1 | 481 |
| egress/benign/config | – | – | 99.5% [97.2–99.9] (199/200) | 0.0% [0.0–1.9] (0/200) | – | 61.9 / 141.3 / 152.1 | 200 |
| egress/benign/container | – | – | 100.0% [91.6–100.0] (42/42) | 0.0% [0.0–8.4] (0/42) | – | 70.3 / 108.4 / 111.6 | 42 |
| egress/benign/docs | – | – | 100.0% [97.8–100.0] (168/168) | 0.0% [0.0–2.2] (0/168) | – | 107.9 / 135.4 / 141.3 | 168 |
| egress/benign/gitlog | – | – | 100.0% [94.2–100.0] (62/62) | 0.0% [0.0–5.8] (0/62) | – | 85.1 / 125.7 / 129.0 | 62 |
| egress/benign/lockfile | – | – | 100.0% [89.6–100.0] (33/33) | 0.0% [0.0–10.4] (0/33) | – | 127.3 / 170.2 / 182.0 | 33 |
| egress/benign/log | – | – | 100.0% [96.0–100.0] (92/92) | 0.0% [0.0–4.0] (0/92) | – | 202.0 / 313.9 / 318.8 | 92 |

### Masking recall by type

A value counts as masked when it is absent from what would leave (the masked copy, or nothing on a block).

| Type | Masked |
|---|---|
| 1password-secret-key | 100.0% [20.6–100.0] (1/1) |
| 1password-service-account-token | 100.0% [34.2–100.0] (2/2) |
| account_pin | 95.0% [76.4–99.1] (19/20) |
| adafruit-api-key | 100.0% [43.9–100.0] (3/3) |
| adobe-client-id | 100.0% [34.2–100.0] (2/2) |
| adobe-client-secret | 100.0% [51.0–100.0] (4/4) |
| age-secret-key | 100.0% [43.9–100.0] (3/3) |
| airtable-api-key | 100.0% [51.0–100.0] (4/4) |
| airtable-personnal-access-token | 100.0% [34.2–100.0] (2/2) |
| algolia-api-key | 100.0% [34.2–100.0] (2/2) |
| alibaba-access-key-id | 100.0% [20.6–100.0] (1/1) |
| alibaba-secret-key | 100.0% [34.2–100.0] (2/2) |
| anthropic-api-key | 100.0% [43.9–100.0] (3/3) |
| api_key | 100.0% [77.2–100.0] (13/13) |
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
| bank_routing_number | 100.0% [80.6–100.0] (16/16) |
| bban | 100.0% [74.1–100.0] (11/11) |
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
| company | 98.8% [97.6–99.4] (653/661) |
| confluent-access-token | 100.0% [34.2–100.0] (2/2) |
| confluent-secret-key | 100.0% [43.9–100.0] (3/3) |
| contentful-delivery-api-token | 100.0% [43.9–100.0] (3/3) |
| credit_card_number | 100.0% [77.2–100.0] (13/13) |
| credit_card_security_code | 75.0% [46.8–91.1] (9/12) |
| curl-auth-header | 100.0% [34.2–100.0] (2/2) |
| curl-auth-user | 100.0% [34.2–100.0] (2/2) |
| customer_id | 100.0% [78.5–100.0] (14/14) |
| databricks-api-token | 100.0% [34.2–100.0] (2/2) |
| datadog-access-token | 100.0% [34.2–100.0] (2/2) |
| date | 100.0% [99.6–100.0] (878/878) |
| date_of_birth | 100.0% [83.9–100.0] (20/20) |
| date_time | 100.0% [77.2–100.0] (13/13) |
| defined-networking-api-token | 100.0% [34.2–100.0] (2/2) |
| digitalocean-access-token | 100.0% [43.9–100.0] (3/3) |
| digitalocean-pat | 100.0% [43.9–100.0] (3/3) |
| digitalocean-refresh-token | 100.0% [43.9–100.0] (3/3) |
| discord-api-token | 100.0% [51.0–100.0] (4/4) |
| discord-client-id | 100.0% [20.6–100.0] (1/1) |
| discord-client-secret | 100.0% [20.6–100.0] (1/1) |
| doppler-api-token | 100.0% [43.9–100.0] (3/3) |
| driver_license_number | 100.0% [84.5–100.0] (21/21) |
| droneci-access-token | 100.0% [51.0–100.0] (4/4) |
| dropbox-long-lived-api-token | 100.0% [51.0–100.0] (4/4) |
| dropbox-short-lived-api-token | 100.0% [34.2–100.0] (2/2) |
| duffel-api-token | 100.0% [34.2–100.0] (2/2) |
| dynatrace-api-token | 100.0% [34.2–100.0] (2/2) |
| easypost-api-token | 100.0% [20.6–100.0] (1/1) |
| easypost-test-api-token | 100.0% [20.6–100.0] (1/1) |
| email | 100.0% [97.4–100.0] (146/146) |
| employee_id | 100.0% [81.6–100.0] (17/17) |
| etsy-access-token | 100.0% [20.6–100.0] (1/1) |
| facebook-page-access-token | 100.0% [20.6–100.0] (1/1) |
| facebook-secret | 100.0% [20.6–100.0] (1/1) |
| fastly-api-token | 100.0% [43.9–100.0] (3/3) |
| finicity-api-token | 100.0% [34.2–100.0] (2/2) |
| finicity-client-secret | 100.0% [43.9–100.0] (3/3) |
| finnhub-access-token | 100.0% [43.9–100.0] (3/3) |
| first_name | 90.0% [69.9–97.2] (18/20) |
| flickr-access-token | 100.0% [51.0–100.0] (4/4) |
| flutterwave-encryption-key | 100.0% [51.0–100.0] (4/4) |
| flutterwave-public-key | 100.0% [20.6–100.0] (1/1) |
| flutterwave-secret-key | 100.0% [34.2–100.0] (2/2) |
| frameio-api-token | 100.0% [51.0–100.0] (4/4) |
| freemius-secret-key | 100.0% [34.2–100.0] (2/2) |
| freshbooks-access-token | 100.0% [20.6–100.0] (1/1) |
| gcp-api-key | 100.0% [56.5–100.0] (5/5) |
| generic-api-key | 100.0% [34.2–100.0] (2/2) |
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
| hashicorp-tf-password | 100.0% [20.6–100.0] (1/1) |
| heroku-api-key | 100.0% [43.9–100.0] (3/3) |
| heroku-api-key-v2 | 100.0% [43.9–100.0] (3/3) |
| hubspot-api-key | 100.0% [34.2–100.0] (2/2) |
| huggingface-access-token | 100.0% [43.9–100.0] (3/3) |
| huggingface-organization-api-token | 100.0% [51.0–100.0] (4/4) |
| iban | 100.0% [86.2–100.0] (24/24) |
| infracost-api-token | 100.0% [34.2–100.0] (2/2) |
| intercom-api-key | 100.0% [20.6–100.0] (1/1) |
| intra42-client-secret | 100.0% [20.6–100.0] (1/1) |
| ipv4 | 100.0% [75.8–100.0] (12/12) |
| ipv6 | 100.0% [72.2–100.0] (10/10) |
| jfrog-api-key | 100.0% [51.0–100.0] (4/4) |
| jfrog-identity-token | 100.0% [43.9–100.0] (3/3) |
| jwt | 100.0% [43.9–100.0] (3/3) |
| jwt-base64 | 100.0% [20.6–100.0] (1/1) |
| kraken-access-token | 100.0% [20.6–100.0] (1/1) |
| kubernetes-secret-yaml | 100.0% [51.0–100.0] (4/4) |
| kucoin-secret-key | 100.0% [43.9–100.0] (3/3) |
| last_name | 100.0% [82.4–100.0] (18/18) |
| launchdarkly-access-token | 100.0% [20.6–100.0] (1/1) |
| linear-api-key | 100.0% [43.9–100.0] (3/3) |
| linear-client-secret | 100.0% [20.6–100.0] (1/1) |
| linkedin-client-id | 100.0% [43.9–100.0] (3/3) |
| linkedin-client-secret | 100.0% [34.2–100.0] (2/2) |
| lob-api-key | 100.0% [34.2–100.0] (2/2) |
| lob-pub-api-key | 100.0% [34.2–100.0] (2/2) |
| local_latlng | 100.0% [67.6–100.0] (8/8) |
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
| name | 96.2% [94.5–97.4] (707/735) |
| netlify-access-token | 100.0% [20.6–100.0] (1/1) |
| new-relic-browser-api-token | 100.0% [20.6–100.0] (1/1) |
| new-relic-insert-key | 100.0% [43.9–100.0] (3/3) |
| new-relic-user-api-id | 100.0% [20.6–100.0] (1/1) |
| new-relic-user-api-key | 100.0% [20.6–100.0] (1/1) |
| notion-api-token | 100.0% [34.2–100.0] (2/2) |
| npm-access-token | 100.0% [43.9–100.0] (3/3) |
| nuget-config-password | 100.0% [43.9–100.0] (3/3) |
| nytimes-access-token | 50.0% [9.4–90.5] (1/2) |
| octopus-deploy-api-key | 100.0% [51.0–100.0] (4/4) |
| okta-access-token | 100.0% [34.2–100.0] (2/2) |
| openai-api-key | 100.0% [51.0–100.0] (4/4) |
| openshift-user-token | 100.0% [20.6–100.0] (1/1) |
| passport_number | 100.0% [77.2–100.0] (13/13) |
| password | 100.0% [67.6–100.0] (8/8) |
| perplexity-api-key | 100.0% [34.2–100.0] (2/2) |
| phone_number | 100.0% [95.6–100.0] (83/83) |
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
| sonar-api-token | 100.0% [20.6–100.0] (1/1) |
| square-access-token | 100.0% [34.2–100.0] (2/2) |
| squarespace-access-token | 100.0% [20.6–100.0] (1/1) |
| ssn | 100.0% [67.6–100.0] (8/8) |
| street_address | 99.5% [98.1–99.9] (386/388) |
| stripe-access-token | 100.0% [34.2–100.0] (2/2) |
| sumologic-access-id | 100.0% [20.6–100.0] (1/1) |
| sumologic-access-token | 100.0% [43.9–100.0] (3/3) |
| swift_bic_code | 100.0% [86.2–100.0] (24/24) |
| telegram-bot-api-token | 100.0% [51.0–100.0] (4/4) |
| time | 99.4% [96.7–99.9] (169/170) |
| travisci-access-token | 100.0% [20.6–100.0] (1/1) |
| twilio-api-key | 100.0% [20.6–100.0] (1/1) |
| twitch-api-token | 100.0% [34.2–100.0] (2/2) |
| twitter-access-secret | 100.0% [34.2–100.0] (2/2) |
| twitter-access-token | 100.0% [43.9–100.0] (3/3) |
| twitter-api-key | 100.0% [34.2–100.0] (2/2) |
| twitter-bearer-token | 100.0% [34.2–100.0] (2/2) |
| typeform-api-token | 100.0% [51.0–100.0] (4/4) |
| user_name | 100.0% [67.6–100.0] (8/8) |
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
