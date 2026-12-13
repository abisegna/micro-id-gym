# GHSA-xwmw-prc4-v3cr — Obot (OAuth DCR / audience confusion)

Verdict: **NOT-VERIFIABLE** (cannot be reproduced within the passive presented-token scope). Not run.

- Package: `github.com/obot-platform/obot` (Go). Affected `<= v0.22.1` (`< 0.23.0`), fixed `0.23.0`.
  Advisory artefact: project release tag `v0.23.0`
  (advisory api.github.com/advisories/GHSA-xwmw-prc4-v3cr).
- Advisory: a chain — unauthenticated OAuth dynamic client registration with an arbitrary external
  redirect URI, authorization auto-completing with no consent screen, and a token minted with the
  victim's full group set. The token element is: "Obot's JWT verification validated the issuer but
  not the audience" — an access token with `aud` = one MCP server was accepted across the victim's
  wider Obot API. Requirement in scope: R1 (`presented_token.aud`).

## Why it cannot be run with the shipped tool

The discriminating token is minted by **Obot's own OAuth flow and signed with Obot's own key**; the
Obot API verifies the signature under its own issuer. There is no external-IdP federation for these
API bearer tokens, so a cross-audience token the Obot API will accept cannot be forged or minted
with an IdP under our control (unlike cases where the product trusts an external JWKS we hold).

Producing the advisory's wrong-audience token requires exercising the full DCR + consent-bypass
chain so that Obot itself mints it. That is a request-side exploit path (the vulnerability's own
chain), not a passive presentation of an externally forged token, and therefore falls outside the
passive presented-token population the test evaluates. The audience-acceptance (R1) is real but is
not reproducible as a passive, externally-presented token here. This matches the prior reassessment
in `_rs-work/tokrest/CASE-53-obot.md`.

No Obot artefact was deployed. No LLM key or cluster was required because the case was not run.

Jar SHA-256 (git show HEAD:frontend/msc-logger-2/msc-logger-2.jar, HEAD 9ae472f5):
`1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d` (not exercised for this case).
