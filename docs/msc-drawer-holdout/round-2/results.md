# Holdout round-2: manual traces annotated before the check, frozen MSC Checker msc-logger-2-672f470.jar

annotations.csv SHA-256: `39b3d8b52e072c50503ac627d49618873d9d2d4b444840bf8c734f4b2363573d`

| Trace | Client | What was done | Expected | Reported | Match |
|---|---|---|---|---|---|
| r2-01 | defaults | user, Chrome via ../capture.sh; annotated by the agent from the trace: four complete logins; after the first, a callback without parameters; after the third, a callback with a shortened state and the redeemed code of the second, then the second callback replayed; all three rejected by the Client | constraint:C3, field:T3.code, field:T3.state, malformed:T3, unexpected:Error, unexpected:duplicate:Callback | unexpected:Error, unexpected:duplicate:Callback | NO |
| r2-02 | defaults | agent, browser pane: home page, /login, correct credentials | none | none | yes |
| r2-03 | CLIENT_AUTH=post | agent: /login, correct credentials, Client sends credentials in the body (client_secret_post); logout page visited at the end | field:T4.Authorization, malformed:T4 | field:T4.Authorization, malformed:T4 | yes |
| r2-04 | defaults | agent: /login, wrong password, then correct password | none | none | yes |
| r2-05 | defaults | agent: complete login, then /login again in the same window with the Keycloak session open (no form) | none | none | yes |
| r2-06 | defaults | agent: on the Keycloak login page, state edited by hand in the authorization request URL (appended xyz), then login; Client checks state | constraint:C3, missing:T4, missing:T5, unexpected:Error | missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | NO |
| r2-07 | CHECK_STATE=0 | agent: state edited by hand in the authorization request URL (appended xyz), then login; Client does not check state | constraint:C3, constraint:C7 | missing:T2, missing:T3, missing:T4, missing:T5 | NO |
| r2-08 | defaults | agent: redirect_uri edited by hand in the authorization request (http://localhost:5050/altro), Client with exact registration | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error, unexpected:duplicate:AuthRequest | NO |
| r2-09 | CLIENT_ID=msc-rp-lax | agent: redirect_uri edited by hand to http://localhost:5050/altro, lax client (wildcard registration); code and state delivered to /altro | constraint:C1, missing:T3, missing:T4, missing:T5, unexpected:anomalous | missing:T3, missing:T4, missing:T5, unexpected:anomalous, unexpected:duplicate:AuthRequest | NO |
| r2-10 | defaults | agent: response_type edited by hand from code to token; AS returns unauthorized_client in the fragment; callback without code and state | constraint:C3, field:T3.code, field:T3.state, malformed:T3, missing:T2, missing:T4, missing:T5, unexpected:Error, value:T1.response_type | constraint:C3, field:T3.code, field:T3.state, malformed:T3, missing:T2, missing:T4, missing:T5, unexpected:Error, unexpected:duplicate:AuthRequest | NO |
| r2-11 | defaults | agent: scope removed by hand from the authorization request, then login; token response without id_token | field:T1.scope, field:T5.id_token | field:T5.id_token, unexpected:duplicate:AuthRequest | NO |
| r2-12 | defaults | agent: complete login, then the callback page reloaded (same code sent again) | unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | yes |
| r2-13 | defaults | agent: complete login, then the callback URL reopened with the state edited by hand (appended xyz); Client checks state | constraint:C3, unexpected:Error, unexpected:duplicate:Callback | unexpected:Error, unexpected:duplicate:Callback | NO |
| r2-14 | CHECK_STATE=0 | agent: complete login, then the callback URL reopened with the state edited by hand; Client does not check state, sends the redeemed code again | constraint:C3, constraint:C7, unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | NO |
| r2-15 | defaults | agent: complete login, then the callback URL reopened without code; Client sends a token request with an empty code | field:T3.code, malformed:T3, unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | NO |
| r2-16 | defaults | agent: /login in two tabs; login completed in the second; Keycloak then completed the first by itself (login-actions restart); Client rejects the first callback (one login per browser cookie) | missing:T4, missing:T5, unexpected:Error | missing:T4, missing:T5, unexpected:Error | yes |
| r2-17 | defaults | agent: /login, login abandoned on the Keycloak page (home page of the Client), /login again and completed | missing:T2, missing:T3, missing:T4, missing:T5 | missing:T2, missing:T3, missing:T4, missing:T5 | yes |
| r2-18 | defaults | agent: /login, correct credentials | none | none | yes |
| r2-19 | CHECK_STATE=0 | agent: /login, correct credentials; Client does not check state | none | none | yes |
| r2-20 | CLIENT_ID=msc-rp-lax | agent: /login, correct credentials; lax client | none | none | yes |
| r2-21 | defaults | agent: nonce removed by hand from the authorization request, then login | field:T1.nonce | unexpected:duplicate:AuthRequest | NO |
| r2-22 | defaults | agent: state removed by hand from the authorization request, then login; callback without state rejected by the Client | constraint:C3, field:T1.state, field:T2.state, field:T3.state, missing:T4, missing:T5, unexpected:Error | constraint:C2, constraint:C3, field:T2.state, field:T3.state, missing:T4, missing:T5, unexpected:Error, unexpected:duplicate:AuthRequest | NO |
| r2-23 | CHECK_STATE=0 | agent: state removed by hand from the authorization request, then login; Client does not check state and redeems the code | constraint:C3, constraint:C7, field:T1.state, field:T2.state, field:T3.state | constraint:C2, constraint:C3, constraint:C7, field:T2.state, field:T3.state, unexpected:duplicate:AuthRequest | NO |
| r2-24 | defaults | agent: client_id edited by hand to msc-rp-lax in the authorization request; Client msc-rp redeems the code, invalid_grant | missing:T5, unexpected:Error | missing:T5, unexpected:Error, unexpected:duplicate:AuthRequest | NO |
| r2-25 | defaults | agent: complete login, then the callback URL reopened with the code replaced by hand (forged-code-123); Client sends it, invalid_grant | constraint:C4, unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | NO |
| r2-26 | CLIENT_ID=msc-rp-lax | agent: lax client, redirect_uri edited by hand to http://attacker.localhost:6060/cb; AS redirects code and state there (nothing listening, not captured) | constraint:C1, missing:T3, missing:T4, missing:T5 | missing:T3, missing:T4, missing:T5, unexpected:duplicate:AuthRequest | NO |
| r2-27 | defaults | agent: complete login, logout from Keycloak (logout pages), second complete login | none | none | yes |
| r2-28 | defaults | agent: home page, /login, two wrong passwords, then the correct one | none | none | yes |
| r2-29 | defaults | agent: complete login, then the callback sent twice more with the redeemed code (a reload of the tab after a blocked pop-up, then the URL opened in a new tab after the home page) | unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | yes |
| r2-30 | defaults | agent: /login with the Keycloak session still open (no form) | none | none | yes |

Alert/no-alert agreement: 30 of 30; same violated constraints (C1-C7): 19 of 30; all findings equal to the annotation: 14 of 30; findings: 64 expected and reported, 17 reported but not expected, 21 expected but not reported.

| Finding | Expected and reported | Reported only | Expected only |
|---|---|---|---|
| constraint:C1 | 0 | 0 | 3 |
| constraint:C2 | 0 | 2 | 0 |
| constraint:C3 | 3 | 0 | 5 |
| constraint:C4 | 0 | 0 | 1 |
| constraint:C7 | 1 | 0 | 2 |
| field:T1.nonce | 0 | 0 | 1 |
| field:T1.scope | 0 | 0 | 1 |
| field:T1.state | 0 | 0 | 2 |
| field:T2.state | 2 | 0 | 0 |
| field:T3.code | 1 | 0 | 2 |
| field:T3.state | 3 | 0 | 1 |
| field:T4.Authorization | 1 | 0 | 0 |
| field:T5.id_token | 1 | 0 | 0 |
| malformed:T3 | 1 | 0 | 2 |
| malformed:T4 | 1 | 0 | 0 |
| missing:T2 | 3 | 2 | 0 |
| missing:T3 | 4 | 2 | 0 |
| missing:T4 | 8 | 1 | 0 |
| missing:T5 | 9 | 1 | 0 |
| unexpected:Error | 13 | 0 | 0 |
| unexpected:anomalous | 1 | 0 | 0 |
| unexpected:duplicate:AuthRequest | 0 | 9 | 0 |
| unexpected:duplicate:Callback | 7 | 0 | 0 |
| unexpected:duplicate:TokenRequest | 5 | 0 | 0 |
| value:T1.response_type | 0 | 0 | 1 |
