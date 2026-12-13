# @cloudflare/workers-oauth-provider - GHSA-qgp8-v765-qxx9 / CVE-2025-4144 - DETECTED (I9) **

- Advisory field: `@cloudflare/workers-oauth-provider` affected `< 0.0.5`, first patched `0.0.5`. "PKCE bypass via
  downgrade attack": the token endpoint derived whether PKCE applied from the stored grant, so a grant created
  without a `code_challenge` let a stolen code be redeemed although a `code_verifier` was presented.
- Releases run: npm `0.0.4` (affected) and `0.0.5` (fixed), each under `wrangler dev --local` (real workerd),
  in a `node:24-bookworm` container, with node_modules in the scratchpad only.
- Deployment: one public client (`tokenEndpointAuthMethod: none`) with one registered redirect URI. The worker's
  default handler auto-approves the authorization (models an app that grants without an interactive page).
- Model: shipped `reference-oidc-idp-code.json` (HEAD) with the deployment redirect URI in C1/I1 (`model.json`).
  Jar: copy of the HEAD jar, SHA-256 `6ae59d5a414ac834...` (recorded in `result.json`).
- Conforming: full PKCE (authorization request with `code_challenge`+S256, token request with the matching
  `code_verifier`).
- Attack (**: the downgraded request is constructed directly rather than by MITM-stripping a real client's
  request): authorization request WITHOUT `code_challenge`, token request WITH a `code_verifier`. On 0.0.4 the
  verifier is ignored and the token is issued; 0.0.5 rejects it ("code_verifier provided for a flow that did not
  use PKCE", 400).

Raw verdict (`runs/*/checker-report.json`, `result.json`):

| cell | I8 | I9 | other codes |
|---|---|---|---|
| affected attack | fail 5/5 | fail 5/5 | - |
| fixed attack | fail 5/5 | pass 5/5 | missing:T5, unexpected:Error (token rejected) |
| affected conforming | pass | pass | none |
| fixed conforming | pass | pass | none |

Distinguishing requirement: I9 (no successful token response when the PKCE binding is violated) - violated 5/5
on the affected attack, 0/5 on the fixed attack, 0 conforming violations. I8 (the verifier/challenge binding
itself) fails on both attack cells because the forged token request is identical on both releases; only the
consequence (a token actually issued) differs, as with the SAML S22-vs-S23/S26 pattern. => DETECTED by the
paper criterion, requirement I9.

Files: `run_case.sh`, `run_woap.py`, `src/worker.js`, `wrangler.toml`, `package.json`, `model.json`, `runs/`.
