# python-social-auth 6.1.1 (CVE-2026-115910) and 6.2.0 (fixed) as Clients on Keycloak 26.4.0

40 runs: 2 versions x 4 scenarios x 5. Oracle: the access to the application observed by the browser (user=...), and the Keycloak event log.
Authorization code injection on a cache/table-backed nonce (the configuration the advisory concerns).

| Version | Scenario | Code-to-token (IdP log) | Reached the application | Deviations reported by MSC Checker |
|---|---|---|---|---|
| socialauth-6.1.1 | conforming | CODE_TO_TOKEN | yes | none |
| socialauth-6.1.1 | nonce-foreign-valid | CODE_TO_TOKEN | yes | constraint:C8, constraint:C9, missing:T2 |
| socialauth-6.1.1 | code-forged | CODE_TO_TOKEN_ERROR | no | constraint:C4, missing:T5, missing:T6, unexpected:Error |
| socialauth-6.1.1 | code-removed | CODE_TO_TOKEN_ERROR | no | constraint:C4, field:T3.code, malformed:T3, missing:T5, missing:T6, unexpected:Error |
| socialauth-6.2.0 | conforming | CODE_TO_TOKEN | yes | none |
| socialauth-6.2.0 | nonce-foreign-valid | CODE_TO_TOKEN | no | constraint:C8, missing:T2, missing:T6, unexpected:Error |
| socialauth-6.2.0 | code-forged | CODE_TO_TOKEN_ERROR | no | constraint:C4, missing:T5, missing:T6, unexpected:Error |
| socialauth-6.2.0 | code-removed | CODE_TO_TOKEN_ERROR | no | constraint:C4, field:T3.code, malformed:T3, missing:T5, missing:T6, unexpected:Error |

| Prediction fixed before the runs | Runs in agreement / runs |
|---|---|
| P1: the Client reaches the application exactly in conforming (both) and nonce-foreign-valid with 6.1.1 | 40/40 |
| P2: C9 reported exactly in the runs of 6.1.1 with the foreign valid nonce | 40/40 |
| P3: C9 reported iff the ID Token nonce mismatches (C8) and the Client reached the application | 40/40 |
