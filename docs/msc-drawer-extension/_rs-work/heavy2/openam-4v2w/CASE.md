# openam - GHSA-4v2w-2wqp-mc85 / CVE-2026-48717 - DETECTED (I9)

- Advisory (patched-versions field): package `org.openidentityplatform.openam:openam-oauth2`, affected `<= 16.0.6`,
  first patched `16.1.1`. Improper authorization in the OAuth2 authorization-code grant: with the realm-wide
  `codeVerifierEnforced` setting at its shipped default (off), a PKCE-protected code is checked only if the caller
  supplies a code_verifier, so omitting the parameter skips PKCE entirely.
- Releases run: official images `openidentityplatform/openam:16.0.6` (affected) and `:16.1.1` (fixed), one at a
  time, embedded configuration run by the first-run configurator (throw-away admin/enc keys, kept outside the repo).
- Client: one confidential OAuth2 client (client_secret_post), scope `profile` only (the `openid` id_token path
  returns a 500 under the embedded HS256 default; the access-token/PKCE path is unaffected). amadmin is the
  resource owner; consent is submitted with the per-request csrf token the consent page embeds.
- Model: shipped `reference-oidc-idp-code.json` (HEAD) with C1/I1 set to the deployment redirect URI (`model.json`).
  Jar: copy of HEAD's jar, SHA-256 `6ae59d5a...0c4c9713`. Requirement of the advisory: I8/I9 (PKCE binding).
- Capture: the consent POST to `/openam/oauth2/authorize` (carries code_challenge in the query) -> User-Agent;
  the token request to `/openam/oauth2/access_token` -> Client.
- Conforming: authorize with code_challenge S256, token WITH the matching code_verifier.
- Attack (the advisory, PoC not a reconstruction): authorize with code_challenge S256, token WITHOUT code_verifier.
  16.0.6 issues the token (200); 16.1.1 answers 400 `code_verifier parameter required`.

Raw verdict (`runs/*/checker-report.json`, aggregated by `summarize.py` -> `result.json`):

| cell | I9 violated | I8 violated | other codes |
|---|---|---|---|
| affected attack | 5/5 | 5/5 | - |
| fixed attack | 0/5 | 5/5 | missing:T5, unexpected:Error (token rejected) |
| affected conforming | 0/5 | 0/5 | none |
| fixed conforming | 0/5 | 0/5 | none |

I9 (no successful token response for a missing/mismatched code_verifier) is violated 5/5 on the affected attack
and 0/5 on the fixed attack: DETECTED. I8 (the request carries no code_verifier for a code issued with a
code_challenge) fails on both attack cells because the forged request is identical in both releases; it is the
request-shape requirement, as in the woap-qgp8 precedent, not a discriminator. Conforming runs violate nothing.

Files: `run_openam.py`, `model.json`, `runs/`, `result.json`.
