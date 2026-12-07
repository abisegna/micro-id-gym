# Known vulnerabilities: report on the browser-visible part

Report of MSC Checker on the events without those between Client and IdP, compared with the full report.

| Software | Scenario | Logins completed (affected / fixed) | Browser-only report, affected | Browser-only report, fixed | Separated by browser-only report | Separated by full report |
|---|---|---|---|---|---|---|
| fastapi-sso | conforming | 5/5 | field:T1.nonce | field:T1.nonce | no | no |
| fastapi-sso | state-forged | 5/0 | constraint:C3, field:T1.nonce | constraint:C3, field:T1.nonce, unexpected:Error | yes | yes |
| fastapi-sso | state-removed | 5/0 | constraint:C3, field:T1.nonce, field:T3.state | constraint:C3, field:T1.nonce, field:T3.state, unexpected:Error | yes | yes |
| Authlib | conforming | 5/5 | none | none | no | no |
| Authlib | state-foreign-valid | 0/0 | constraint:C3, unexpected:Error | constraint:C3, unexpected:Error | no | yes |
| Authlib | state-forged | 0/0 | constraint:C3, unexpected:Error | constraint:C3, unexpected:Error | no | no |
| Authlib | state-removed | 0/0 | constraint:C3, field:T3.state, unexpected:Error | constraint:C3, field:T3.state, unexpected:Error | no | no |
| Authlib (login CSRF) | login-csrf | 5/0 | missing:T1, missing:T2 | missing:T1, missing:T2, unexpected:Error | yes | yes |
| python-social-auth | conforming | 5/5 | unexpected:AppAccess | unexpected:AppAccess | no | no |
| python-social-auth | code-forged | 0/0 | constraint:C4, unexpected:Error | constraint:C4, unexpected:Error | no | no |
| python-social-auth | code-removed | 0/0 | constraint:C4, field:T3.code, malformed:T3, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, unexpected:Error | no | no |
| python-social-auth | nonce-foreign-valid | 5/0 | missing:T2, unexpected:AppAccess | missing:T2, unexpected:Error | yes | yes |
| better-auth (state in a cookie) | conforming | 0/0 | field:T1.nonce, unexpected:Error, unexpected:anomalous | field:T1.nonce, unexpected:Error, unexpected:anomalous | no | no |
| better-auth (state in a cookie) | state-forged | 0/0 | constraint:C3, field:T1.nonce, unexpected:Error, unexpected:anomalous | constraint:C3, field:T1.nonce, unexpected:Error, unexpected:anomalous | no | yes |
| better-auth (state in a cookie) | state-removed | 0/0 | constraint:C3, field:T1.nonce, field:T3.state, unexpected:Error | constraint:C3, field:T1.nonce, field:T3.state, unexpected:Error | no | no |
| better-auth (login can complete) | conforming | 5/5 | field:T1.nonce | field:T1.nonce | no | no |
| better-auth (login can complete) | state-forged | 5/0 | constraint:C3, field:T1.nonce | constraint:C3, field:T1.nonce, unexpected:Error, unexpected:anomalous | yes | yes |
| better-auth (login can complete) | state-removed | 0/0 | constraint:C3, field:T1.nonce, field:T3.state, unexpected:Error | constraint:C3, field:T1.nonce, field:T3.state, unexpected:Error | no | no |

| Prediction fixed before the analysis | Cases in agreement / cases |
|---|---|
| B1: the browser-only report separates the releases exactly when the login completes with one release only | 18/18 |
| B2: code redeemed by the affected release, no login completed: equal browser-only reports, C7 in the full report | 2/2 (Authlib state-foreign-valid, better-auth (state in a cookie) state-forged) |
