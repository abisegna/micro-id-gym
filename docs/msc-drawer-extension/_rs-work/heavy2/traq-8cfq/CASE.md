# traQ - GHSA-8cfq-jgf7-8m27 / CVE-2026-63198 - DETECTED (I20)

- Advisory (patched-versions field): `github.com/traPtitech/traQ` affected
  `< 1.0.0-rc.2.0.20260629134940-5510fe8aa9bb`; first patched that Go pseudo-version (commit 5510fe8a, released
  v3.28.3). In OAuth2 silent authorization (`prompt=none`) with an empty/omitted `scope`, all scopes registered
  for the client became eligible and the prior-consent check ran against the empty requested set, so a token with
  broader scopes than consented could be issued without additional consent.
- Releases run: official images `ghcr.io/traptitech/traq:3.28.2` (affected) and `:3.28.3` (fixed), one at a time,
  each with its own MariaDB 11.4 (official image) and a fresh `traq` database per release.
- Setup: one public OAuth2 client registered with scopes [read, write]; the user holds a PRIOR partial consent to
  scope `read` only (a token issued through a normal consent flow). Deployment parameter I20.values = [read].
- Model: shipped `reference-oidc-idp-code.json` (HEAD) with I20.values=[read] and C1/I1 set to the redirect URI
  (`model.json`). Jar: HEAD's jar, SHA-256 `6ae59d5a...0c4c9713`.
- Capture: the authorization request (GET /api/v3/oauth2/authorize with prompt=none) -> User-Agent; the token
  request -> Client.
- Conforming: prompt=none with scope=read (within the prior consent); token scope equals requested so the
  response omits `scope` -> I20 not evaluable, no violation.
- Attack (the advisory, PoC not a reconstruction): prompt=none with an empty scope. 3.28.2 expands to all
  registered scopes and issues `read write`; 3.28.3 answers `error=consent_required` (no code, no token).

Raw verdict (`runs/*/checker-report.json` -> `result.json`):

| cell | I20 violated | other codes |
|---|---|---|
| affected attack | 5/5 | - |
| fixed attack | 0/5 | missing:T2/T4/T5, unexpected:Error (blocked at authorize with consent_required) |
| affected conforming | 0/5 | none |
| fixed conforming | 0/5 | none |

I20 (the granted scope is within the scope the resource owner consented to) is violated 5/5 on the affected
attack (token scope `read write`, consent only `read`) and 0/5 on the fixed attack: DETECTED. Conforming runs
violate nothing.

Files: `run_traq.py`, `model.json`, `runs/`, `result.json`.
