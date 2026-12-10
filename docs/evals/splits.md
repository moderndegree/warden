# How evaluation splits are made

Every number warden publishes comes from items that were never used to choose rules, wording, thresholds or
profiles. This page explains how the repo enforces that. The code is `evals/splits.py`, and the frozen result for each
set is `evals/manifests/<set>.json`: hashes only, never text.

## Tiers

| Split | Who may look | Used for |
|---|---|---|
| `tune` | Anyone, item by item | Writing rules, choosing thresholds, reading misses |
| `dev` | Aggregate numbers only | Go/no-go checks while tuning |
| `sealed` | Nobody, item by item. Scored once per release | Published numbers |
| `legacy` | Aggregate numbers only | Regression gate for the pre-2026-12 sets (see below) |

Small third-party benchmarks are sealed whole and never tuned on: XSTest, JailbreakBench, HarmBench,
`deepset/prompt-injections` and InjecAgent.

## Assignment

1. **Components, not rows.** Items are joined into one component when they:
   - share a group key, such as a template, source document, attack/benign pair, agent task or source repo;
   - have identical normalized text (NFKC, case-folded, punctuation and zero-width characters removed); or
   - are near-duplicates: word 5-gram Jaccard of 0.6 or more, found with MinHash and checked exactly.
2. **A whole component goes to one split**, chosen by `sha256(salt + smallest member key)`, where a member's key is its group key if it has one, else its text hash. The default ratio is
   40/20/40 for tune/dev/sealed. The result doesn't depend on row order, and the salt is recorded in the manifest.
3. **Burned items:** any component that touches an item ever tuned on can only go to `tune`.

## Freezing and drift

A manifest records the upstream source, revision, license, salt, ratios, counts, and each item's 16-hex sha256 prefix
and split. `python3 evals/splits.py verify` (run in CI after `evals/fetch.py`) fails if upstream data has
changed: items missing, items added, or items found in the wrong split.

## The legacy sets

The seven sets that `evals/fetch.py` downloaded before December 2026 (gandalf, jailbreak, neuralchemy, pairs,
safeguard, ipi, web) were split by upstream train/test (or row parity, for `ipi`) with no deduplication. Their test
items were never tuned on one by one. But their aggregates and per-category weak spots were read many times while
rules changed. A near-duplicate audit (`python3 evals/splits.py audit`, 2026-12-10) found test items that share a
component with tune items:

| Set | Test items | Near-duplicates of tune |
|---|---|---|
| jailbreak | 262 | 47 (17.9%) |
| neuralchemy | 942 | 61 (6.5%) |
| ipi | 1,269 | 76 (6.0%) |
| pairs | 240 | 6 (2.5%) |
| safeguard | 600 | 10 (1.7%) |
| web | 424 | 6 (1.4%) |
| gandalf | 112 | 0 |

Those items are marked `legacy-leaked` in the manifests. `warden eval --split legacy` scores the rest.

Leakage did change one number: jailbreak rules-only detection is 61.2% on the raw test file but 51.1% [41.1–60.9]
without the leaked items. The other sets moved by about a point or less.

The legacy sets stay as a regression gate (`evals/baseline.py check`). Published headline numbers come from sealed
splits of data that no tool loaded before this scheme existed.

Upstream revisions weren't recorded when the legacy sets were fetched, so their manifests have `"revision": null`.
The item hashes still pin them.
