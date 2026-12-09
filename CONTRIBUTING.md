# Contributing

Thanks for helping. A few rules keep warden trustworthy. Everyone taking part follows the
[code of conduct](CODE_OF_CONDUCT.md). Security problems go to the private channel in [SECURITY.md](SECURITY.md), never
a public issue.

Missed attacks and false positives are the most useful reports: use the *Missed attack or false positive* issue form,
with a made-up or public example (never private text).

## Setup

```bash
git clone https://github.com/moderndegree/warden && cd warden
python3 -m pip install -e '.[re2]'          # PyYAML is the only required dependency
python3 -m unittest discover -s tests -t .  # offline; models are stubbed
pipx run ruff==0.17.6 check .               # the lint CI runs (rules in pyproject.toml)
python3 evals/fetch.py && python3 evals/baseline.py check --golden rules_only   # verdicts unchanged
```

## Every change

- **Has tests.** A bug fix has a test that failed before it.
- **Keeps verdicts.** `python3 evals/baseline.py check --golden rules_only` must report every verdict identical.
  If a change is *meant* to change verdicts, say so in the PR, show the before/after counts per set, and update
  the golden file in the same commit (`python3 evals/baseline.py score` with `WARDEN_CONFIG_DIR=warden/defaults`).
- **Is tuned on the tune split only.** Use `python3 evals/analyze.py tune` to choose a rule or threshold, and
  report the tune numbers. The test split is scored once, to measure; `analyze.py` won't show its texts.
- **Keeps latency.** `tests/test_perf.py` holds the rules-only budget. Run it on an idle machine.
- **Passes lint** (`ruff check .`). A `# noqa` needs a reason after it.
- **Adds a CHANGELOG entry** under "Unreleased".

## Integration tiers

- **Tier 1**: `warden serve` (with `--proxy`), `warden mcp` and the Python API. They have end-to-end tests in CI,
  and a release doesn't ship with one broken. A change to one of them needs tests through its real interface
  (HTTP, JSON-RPC).
- **Community**: Claude Code, Hermes, OpenCode, Strands, LiteLLM, Open WebUI, n8n and the shell skill. Each tracks
  another project's plugin API. Keep them thin: they call the Guard API and add no checks of their own. A fix needs
  a test with that framework faked, as `tests/test_integrations.py` does. If an integration breaks and nobody fixes
  it, it can be moved to `contrib/` or dropped in a later release.

## Security ground rules

- **No text in logs.** Not in events, server logs, exceptions or metrics labels. Use ids, counts, categories.
- **No egress unless configured.** Any new network call goes through `backends.endpoint_allowed` and
  `network.allow`.
- **Every regex is linear.** No nested quantifiers over overlapping classes; bound repetition. `tests/test_fuzz.py`
  audits every compiled pattern; keep it passing. User-supplied patterns go through `core/saferegex`.
- **Secure defaults.** Loopback binds; auth off loopback; files 0600; new detectors off by default.
- **No model weights in the repo**, and no vendor names or marks in identifiers.

## Detectors and rules

- A rule's finding needs an `id`, a `severity` and a short `title`; evidence is a short excerpt, never the
  whole text.
- Tune on the **tune** splits only (`evals/analyze.py tune`). Never look at miss texts from the test split.
- New external facts (an API shape, a model's label set, a license) go in `docs/references.md` with the source
  and the date checked.

## Licenses

Contributions are under Apache-2.0. Data or word lists from elsewhere need an OSI- or CC-BY-compatible license,
recorded in `NOTICE` and `docs/references.md`.
