# Live scenarios on Keycloak 26, plain OAuth 2.0 with an outcome classified without MSC Checker

9 scenarios, 5 runs each. Outcome: classified from the log of the browser driver, with the response markers of the test Client and of the AS, without reading the findings of MSC Checker.

| Scenario | Runs | Interpreted outcome | Recorded response marker | Deviations reported by MSC Checker |
|---|---|---|---|---|
| conforming | 5 | token | 200 Login completed (token_type=Bearer, id_token=no). | none |
| state-checked | 5 | rejected | 400 Invalid state: request rejected. | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| csrf | 5 | token | 200 Login completed (token_type=Bearer, id_token=no). | constraint:C3, constraint:C7 |
| redirect-strict | 5 | as_error | no login form ( 400 Sign in to msc-study  | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error |
| redirect-lax | 5 | redirected_to_test_uri | 0 connection failed (RemoteDisconnected) | constraint:C1, missing:T3, missing:T4, missing:T5 |
| client-secret-post | 5 | token | 200 Login completed (token_type=Bearer, id_token=no). | field:T4.Authorization, malformed:T4 |
| http-drop-code | 5 | token_failed | 502 Token request failed: HTTP 400 | constraint:C4, field:T3.code, malformed:T3, missing:T5, unexpected:Error |
| http-drop-state | 5 | rejected | 400 Invalid state: request rejected. | constraint:C3, field:T3.state, missing:T4, missing:T5, unexpected:Error |
| http-drop-state-unchecked | 5 | token | 200 Login completed (token_type=Bearer, id_token=no). | constraint:C3, constraint:C7, field:T3.state |

| Agreement check | Runs in agreement / runs considered (iff checks: whole suite, including runs where both sides are false; one-way checks: runs that satisfy the premise) |
|---|---|
| C7 reported iff the Client obtained an access token after a forged or removed state (faults injected by the driver) | 45/45 |
| Client rejected the callback iff T4 is missing after C3 or a missing state | 45/45 |
| C1 with an AuthResponse (T2 present) iff the authorization response named the out-of-list test URI | 45/45 |
| C1 with T2 missing iff the AS refused the request with an error page | 45/45 |
| C7 reported whenever the Client obtained an access token with a forged or removed state (faults injected by the driver) | 10/10 |
| Callback without code reported as a defect of T3 rather than as a missing T3 | 5/5 |
