# doorkeeper-openid_connect GHSA-m6vc-f87m-cc2h / CVE-2026-44476 - DETECTED (I17) **

- Advisory patched-versions field: affected `= 1.9.0`, first patched `1.10.0`.
- Releases run: gem `doorkeeper-openid_connect` 1.9.0 (affected) and 1.10.0 (fixed), with `doorkeeper` 5.8.2,
  Rails 7.1.5.1, sqlite3, on official `ruby:3.2-slim`. One container per release, removed after each.
- Root cause (gem source): 1.9.0 `DynamicClientRegistrationController` hard-codes `confidential: false` yet
  returns a `client_secret` and advertises `client_secret_basic/post`. 1.10.0 derives `confidential` from the
  requested `token_endpoint_auth_method` (default `client_secret_basic` -> confidential) and only returns a
  secret for confidential clients.
- Deployment: `resource_owner_authenticator` auto-returns a fixed user and `skip_authorization true`, so the
  authorization-code flow is driven without an interactive login/consent page. `dynamic_client_registration true`.
- Reconstruction (**): the advisory PoC redeems with `grant_type=client_credentials`; the shipped model is the
  authorization-code flow (reference-oidc-idp-code.json), so the same condition (a DCR client that was issued a
  secret authenticates with none) is exercised through I17 on the auth-code flow and reported with **.
- Attack: DCR-register a client (out of band, not a flow message), drive authorize -> code, redeem the code with
  `client_id` only, no `client_secret`. Conforming: redeem with the issued `client_secret`.
- Model: shipped `reference-oidc-idp-code.json`; per-run deployment params C1/I1 = redirect_uri, I17.clients =
  [the DCR client_id]. Jar: pinned HEAD copy, SHA-256 prefix 6ae59d5a (HEAD 637b5188 per lnot; matches `jar_sha256`).

Raw verdict (runs/*/checker-report.json via summarize.py -> result.json):
| cell | I17 violated | other codes |
|---|---|---|
| aff attack | 5/5 | constraint:I17 |
| aff conforming | 0/5 | none |
| fix attack | 0/5 (401 invalid_client, no token) | missing:T5, unexpected:Error (no token issued; attack cell, out of scope per CRITERION-DECISION) |
| fix conforming | 0/5 | none |

Status: DETECTED.
