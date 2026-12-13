# B6, Keycloak token exchange refuses an invalid subject_token (GHSA-rr5q-3xwr-f323, CVE-2026-9704)

Verdict: **NOT REPRODUCED here**. No attack run was produced, so there is no detection number. No model change was
made. Reason below; the Keycloak behaviour was observed live on 26.6.2 (affected) with the Logger's reference jar.

## What the advisory says
An oversized `subject_token` (> 4000 chars) is "silently dropped, causing the system to fall back to client
credentials", so a low-privilege user obtains a token with the client's service-account permissions. Fix commit
f1e5b777 raises the length limit for token parameters and fails fast on them.

## What was observed (own realm `bcte`, container msc-bc-kc2, port 12301; client `exch` with a `privileged`
service account, public client `login`, low-privilege user `alice`)
- Live confirmation of the drop: the server log shows `The size of OIDC parameter 'subject_token' is longer (6066)
  than allowed (4000). Ignoring the parameter.` on 26.6.2. So the trigger reproduces.
- **Standard token exchange (v2, the default in 26.6):** after the oversized `subject_token` is dropped, the endpoint
  answers `400 invalid_request` ("Parameter 'subject_token' required for standard token exchange"). The same with the
  parameter omitted. So the v2 path is not exploitable as the advisory describes: it errors, it does not fall back.
- **Legacy token exchange (v1, `--features=token-exchange`):** a request whose `subject_token` is dropped/omitted
  reaches `V1TokenExchangeProvider.exchangeClientToOIDCClient` and throws a `NullPointerException` (500) in this realm.
  The "fall back to client credentials" that yields the service-account token needs the v1 fine-grained exchange
  permissions (impersonation / client policies) and an audience configuration that I could not set up by realm import
  to reach the token-issuing path. No run issued a service-account token, so no attack run was recorded.

## Why no verdict
The detection logic would be sound (the subject_token is presented to the AS; an invalid one that is nonetheless
answered with a token violates R6, RFC 8693 Section 2.2.2). But a verdict requires an attack run in which the affected
release actually issues the escalated token, and I could not reproduce that here without the exact v1 permission
setup. Per the honesty rule I do not score a non-reproduced attack and do not substitute a different one.

## Leftovers
Container msc-bc-kc2 and realm are torn down; no images beyond the Keycloak 26.6.x base (shared) were built.
