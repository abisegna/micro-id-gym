# Known vulnerabilities rechecked with the unchanged models

Recorded runs, frozen MSC Checker; models of the evaluation with only C1 set to the deployment.

| Case | Model | Scenario | Release | Runs | Reported (unchanged model) | Reported (adapted model, published) |
|---|---|---|---|---|---|---|
| social-auth | nonce | conforming | socialauth-6.1.1 | 5 | none | none |
| social-auth | nonce | nonce-foreign-valid | socialauth-6.1.1 | 5 | constraint:C8, missing:T2 | constraint:C8, constraint:C9, missing:T2 |
| social-auth | nonce | code-forged | socialauth-6.1.1 | 5 | constraint:C4, missing:T5, unexpected:Error | constraint:C4, missing:T5, missing:T6, unexpected:Error |
| social-auth | nonce | code-removed | socialauth-6.1.1 | 5 | constraint:C4, field:T3.code, malformed:T3, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T5, missing:T6, unexpected:Error |
| social-auth | nonce | conforming | socialauth-6.2.0 | 5 | none | none |
| social-auth | nonce | nonce-foreign-valid | socialauth-6.2.0 | 5 | constraint:C8, missing:T2, unexpected:Error | constraint:C8, missing:T2, missing:T6, unexpected:Error |
| social-auth | nonce | code-forged | socialauth-6.2.0 | 5 | constraint:C4, missing:T5, unexpected:Error | constraint:C4, missing:T5, missing:T6, unexpected:Error |
| social-auth | nonce | code-removed | socialauth-6.2.0 | 5 | constraint:C4, field:T3.code, malformed:T3, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T5, missing:T6, unexpected:Error |
| social-auth | base | conforming | socialauth-6.1.1 | 5 | none | none |
| social-auth | base | nonce-foreign-valid | socialauth-6.1.1 | 5 | missing:T2 | constraint:C8, constraint:C9, missing:T2 |
| social-auth | base | code-forged | socialauth-6.1.1 | 5 | constraint:C4, missing:T5, unexpected:Error | constraint:C4, missing:T5, missing:T6, unexpected:Error |
| social-auth | base | code-removed | socialauth-6.1.1 | 5 | constraint:C4, field:T3.code, malformed:T3, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T5, missing:T6, unexpected:Error |
| social-auth | base | conforming | socialauth-6.2.0 | 5 | none | none |
| social-auth | base | nonce-foreign-valid | socialauth-6.2.0 | 5 | missing:T2, unexpected:Error | constraint:C8, missing:T2, missing:T6, unexpected:Error |
| social-auth | base | code-forged | socialauth-6.2.0 | 5 | constraint:C4, missing:T5, unexpected:Error | constraint:C4, missing:T5, missing:T6, unexpected:Error |
| social-auth | base | code-removed | socialauth-6.2.0 | 5 | constraint:C4, field:T3.code, malformed:T3, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T5, missing:T6, unexpected:Error |
| authentik | saml | conforming | 2026.8.1 | 5 | field:T1.RelayState, field:T2.RelayState, field:T3.RelayState | none |
| authentik | saml | conforming | 2026.8.2 | 5 | field:T1.RelayState, field:T2.RelayState, field:T3.RelayState | none |
| authentik | saml | confusion-foreign-sp | 2026.8.1 | 5 | constraint:C3, constraint:C8, field:T1.RelayState, field:T3.RelayState, missing:T2 | constraint:C3, constraint:C8, missing:T2 |
| authentik | saml | confusion-foreign-sp | 2026.8.2 | 5 | constraint:C3, field:T1.RelayState, field:T3.RelayState, missing:T2, missing:T4, unexpected:Error | constraint:C3, missing:T2, missing:T4, unexpected:Error |
| authentik | saml | confusion-unsolicited | 2026.8.1 | 5 | constraint:C3, constraint:C8, field:T1.RelayState, field:T3.RelayState, missing:T2 | constraint:C3, constraint:C8, missing:T2 |
| authentik | saml | confusion-unsolicited | 2026.8.2 | 5 | constraint:C3, constraint:C8, field:T1.RelayState, field:T3.RelayState, missing:T2 | constraint:C3, constraint:C8, missing:T2 |

| Prediction (fixed before the check) | Runs in agreement |
|---|---|
| U1: social-auth/nonce, report as predicted | 40/40 |
| U2: social-auth/base, report as predicted | 40/40 |
| U3: authentik/saml, report as predicted | 30/30 |
