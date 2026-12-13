# @cloudflare/workers-oauth-provider - GHSA-4pc9-x2fx-p7vj / CVE-2025-4143 - DETECTED (I1) **

- Advisory field: `@cloudflare/workers-oauth-provider` affected `< 0.0.5`, first patched `0.0.5`. The authorize
  endpoint did not check that `redirect_uri` was among the set registered for the client (only the token
  endpoint did). The attack requires an application that auto-re-authorizes a previously authorized client.
- Releases run: npm `0.0.4` (affected) and `0.0.5` (fixed), each under `wrangler dev --local` (real workerd),
  `node:24-bookworm` container, node_modules in the scratchpad only.
- Deployment: one public client with a single registered redirect URI `http://localhost:12919/cb`. The worker's
  default handler auto-approves the authorization, modelling the auto-re-authorization precondition.
- Model: shipped `reference-oidc-idp-authz.json` (HEAD) with the registered redirect URI in C1/I1 (`model.json`).
  Jar: copy of the HEAD jar, SHA-256 `6ae59d5a414ac834...` (in `result.json`). Only the authorization step
  (T1 AuthRequest, T2 AuthResponse) is captured.
- Conforming: authorize with the registered redirect URI.
- Attack (**: the auto-approval stands in for the app's auto-re-authorization, and the request is constructed
  directly rather than carried by a tricked victim): authorize with `redirect_uri=http://localhost:12939/attacker-cb`,
  not registered for the client. On 0.0.4 the AS answers 302 to the attacker URI with a code; 0.0.5 rejects the
  request at `parseAuthRequest` (400 invalid_request, no authorization response).

Raw verdict (`runs/*/checker-report.json`, `result.json`):

| cell | C1 | I1 | other codes |
|---|---|---|---|
| affected attack | fail 5/5 | fail 5/5 | - |
| fixed attack | fail 5/5 | pass 5/5 | missing:T2, unexpected:Error (authorize rejected) |
| affected conforming | pass | pass | none |
| fixed conforming | pass | pass | none |

Distinguishing requirement: I1 (the AS sends its response only to a registered redirect URI) - violated 5/5 on
the affected attack, 0/5 on the fixed attack, 0 conforming violations. C1 (the request's redirect_uri is
registered) fails on both attack cells because the forged request is identical on both releases. => DETECTED by
the paper criterion, requirement I1.

Files: `run_case.sh`, `run_woap_authz.py`, `src/worker.js`, `wrangler.toml`, `package.json`, `model.json`, `runs/`.
