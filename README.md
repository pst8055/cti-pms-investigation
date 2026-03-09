# From Public Code to Presidential Suites

> A full-chain OSINT investigation: how a single GitHub search uncovered hardcoded credentials that could access live guest data at hotel properties hosting G20 summits and heads of state.

## Interactive Visual Story

**[View the visual, non-technical version of this investigation](https://pst8055.github.io/cti-pms-investigation/)**

Not a security professional? The interactive site tells the same story with illustrations and plain language — including why this matters when the same hotel PMS is used at properties that have hosted **G20 summits and heads of state**.

---

## What's Here

| File | Description |
|------|-------------|
| [INVESTIGATION_WRITEUP.md](INVESTIGATION_WRITEUP.md) | Full technical writeup with ASCII art diagrams |
| [docs/](docs/) | Interactive visual story (GitHub Pages) |
| [evidence_masked.png](evidence_masked.png) | Redacted screenshot of intercepted live guest record |

## The Investigation

Starting from a single subdomain, this defensive CTI engagement mapped:

- **200+ subdomains** across 4 AWS regions
- **Two authentication systems** reverse-engineered (HMAC + Cognito SSO)
- **Contractor supply chain** with hardcoded production credentials in public repos
- **Live guest PII** accessible via exposed DataStream API (191 fields/record)
- **189 stolen credentials** on dark web markets
- **4+ hotel brands** at risk through shared platform

## Interactive Story

The `docs/` folder contains a visual, non-technical narrative of the investigation designed for a general audience.

**Live site:** Enable GitHub Pages (source: `docs/` folder) to host it.

## Disclaimer

This investigation was conducted as an authorized defensive CTI engagement. All client and third-party names are anonymized per NDA. Credentials shown are redacted or revoked. No systems were harmed.

---

**Tags:** `#OSINT` `#CTI` `#SupplyChain` `#CredentialExposure` `#AWS` `#Cognito` `#GitHubDorking` `#Hospitality` `#PMS` `#StealerLogs` `#WAFBypass`
