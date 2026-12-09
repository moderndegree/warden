## What and why

## Checklist
- [ ] Tests: a bug fix has a test that failed before it.
- [ ] `python -m unittest discover -s tests -t .` passes.
- [ ] `python evals/baseline.py check --golden rules_only` reports every verdict identical, **or** this PR changes
      verdicts on purpose and shows the before/after counts per set (and updates the golden file).
- [ ] No text under inspection in logs, events, errors or metrics; any new network call goes through `network.allow`.
- [ ] CHANGELOG entry under "Unreleased".
