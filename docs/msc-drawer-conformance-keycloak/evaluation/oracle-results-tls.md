# Live scenarios on Keycloak 26 over HTTPS with an independent outcome oracle

9 scenarios, 5 runs each. Oracle: outcome observed by the browser driver and the test Client, independently of the checker.

| Scenario | Runs | Observed outcome (oracle) | Deviations reported by the checker |
|---|---|---|---|
| conforming | 5 | 200 Login completed (token_type=Bearer, id_token=yes). | none |
| state-checked | 5 | 400 Invalid state: request rejected. | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| csrf | 5 | 200 Login completed (token_type=Bearer, id_token=yes). | constraint:C3, constraint:C7 |
| redirect-strict | 5 | no login form ( 400 Sign in to msc-study  | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error |
| redirect-lax | 5 | 0 connection failed (RemoteDisconnected) | constraint:C1, missing:T3, missing:T4, missing:T5 |
| client-secret-post | 5 | 200 Login completed (token_type=Bearer, id_token=yes). | field:T4.Authorization, malformed:T4 |
| http-drop-code | 5 | 502 Token request failed: HTTP 400 | missing:T3, missing:T5, unexpected:Error |
| http-drop-state | 5 | 400 Invalid state: request rejected. | field:T3.state, missing:T4, missing:T5, unexpected:Error |
| http-drop-state-unchecked | 5 | 200 Login completed (token_type=Bearer, id_token=yes). | field:T3.state |

| Agreement check | Runs in agreement / runs to which the check applies |
|---|---|
| C7 reported iff the Client obtained an access token after a forged state (fault injected by the driver) | 45/45 |
| Client rejected the callback iff T4 is missing after C3 or a missing state | 45/45 |
| C1 with an AuthResponse (T2 present) iff the AS redirected the browser to the attacker URI | 45/45 |
| C1 with T2 missing iff the AS refused the request with an error page | 45/45 |
| C7 reported whenever the Client obtained an access token with a forged or removed state (faults injected by the driver) | 5/10 |
| Callback without code reported as a defect of T3 rather than as a missing T3 | 0/5 |
