# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub's **"Report a vulnerability"** (Security tab → Advisories)
on [moderndegree/warden](https://github.com/moderndegree/warden), or by email to Brian Lewis
<brian@moderndegree.com>. Do not open a public issue for a vulnerability.

Include what you can: the version (`warden --version`), the policy (or the relevant part), an input that
reproduces it, and what you expected. An evasion (an attack warden allows) is welcome too, but is not a
vulnerability by itself unless it breaks a documented guarantee: see [THREAT_MODEL.md](THREAT_MODEL.md).

We aim to acknowledge within 7 days and to agree a disclosure date with you; fixes ship in a patch release with a
CHANGELOG entry and an advisory.

## What counts

- text under inspection appearing in logs, events, metrics, errors or files;
- text sent to an endpoint that `network.allow` doesn't list;
- authentication or TLS bypass in `warden serve`, or a bind that should have been refused;
- crashes, hangs or super-linear time on any input (ReDoS);
- a forged framing delimiter or selective-evaluation tag that changes what is evaluated;
- a documented guarantee in THREAT_MODEL.md not holding.

## Supported versions

The latest minor release gets security fixes.

## Verifying a release

```bash
pip download --no-deps warden-guardrails==VERSION && gh attestation verify warden_guardrails-*.whl -R moderndegree/warden
cosign verify ghcr.io/moderndegree/warden-guardrails:VERSION \
  --certificate-identity-regexp '^https://github.com/moderndegree/warden/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The image is signed with cosign 3 (signatures stored as OCI referrers; older cosign reports "no signatures
found"). The signature is on the multi-platform index, which the tag names; a single platform's manifest digest,
as `podman image inspect` shows it, isn't signed itself.
