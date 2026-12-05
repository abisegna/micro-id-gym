# Holdout round-3: manual traces annotated before the check, frozen MSC Checker msc-logger-2-b3902f2.jar

annotations.csv SHA-256: `add660533bbaa0345b2fbd511625fa06099bc4fcf8e3c476cbf6f04307146eea`

| Trace | Client | What was done | Expected | Reported | Match |
|---|---|---|---|---|---|
| r3-01 | defaults | agent: /login, correct credentials | none | none | yes |
| r3-02 | defaults | agent: redirect_uri edited by hand to http://localhost:5050/cb/ (trailing slash), exact registration; AS error page | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error, unexpected:duplicate:AuthRequest | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error, unexpected:duplicate:AuthRequest | yes |
| r3-03 | defaults | agent: Keycloak login page reloaded (same authorization request), then login | none | unexpected:duplicate:AuthRequest | NO |
| r3-04 | defaults | agent: prompt=login added by hand to the authorization request (a parameter allowed by OIDC, not among the model fields), then login | none | none | yes |
| r3-05 | defaults | agent: /login in two tabs; the first completed first; the Client rejects its callback (cookie of the second login); Keycloak then completes the second by itself | missing:T4, missing:T5, unexpected:Error | missing:T4, missing:T5, unexpected:Error | yes |
| r3-06 | CHECK_STATE=0 | agent: /login, correct credentials; Client does not check state | none | none | yes |
| r3-07 | CHECK_STATE=0 | agent: complete login, then the callback URL reopened without state; Client does not check state and sends the redeemed code again | constraint:C3, constraint:C7, field:T3.state, unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | constraint:C3, constraint:C7, field:T3.state, unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | yes |
| r3-08 | defaults | agent: http://localhost:5050/cb opened directly, without parameters and without a login | field:T3.code, field:T3.state, malformed:T3, missing:T1, missing:T2, missing:T4, missing:T5, unexpected:Error | field:T3.code, field:T3.state, malformed:T3, missing:T1, missing:T2, missing:T4, missing:T5, unexpected:Error | yes |
| r3-09 | defaults | agent: response_type edited by hand to 'code id_token' (hybrid); AS returns unauthorized_client in the fragment; callback without parameters | constraint:C3, field:T3.code, field:T3.state, malformed:T3, missing:T2, missing:T4, missing:T5, unexpected:Error, unexpected:duplicate:AuthRequest, value:T1.response_type | constraint:C3, field:T3.code, field:T3.state, malformed:T3, missing:T2, missing:T4, missing:T5, unexpected:Error, unexpected:duplicate:AuthRequest, value:T1.response_type | yes |
| r3-10 | defaults | agent: client_id edited by hand to an unknown client (foo); AS error page Client not found | missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error, unexpected:duplicate:AuthRequest | missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error, unexpected:duplicate:AuthRequest | yes |
| r3-11 | CLIENT_ID=msc-rp-lax | agent: lax client, redirect_uri edited by hand to http://localhost:5050/cb?x=1; the Client redeems the code with its own redirect_uri, invalid_grant | constraint:C1, missing:T5, unexpected:Error, unexpected:duplicate:AuthRequest | constraint:C1, missing:T5, unexpected:Error, unexpected:duplicate:AuthRequest | yes |
| r3-12 | CLIENT_AUTH=post CHECK_STATE=0 | agent: /login, correct credentials; Client sends its credentials in the body, does not check state | field:T4.Authorization, malformed:T4 | field:T4.Authorization, malformed:T4 | yes |
| r3-13 | CLIENT_AUTH=post CHECK_STATE=0 | agent: state edited by hand in the authorization request (prefix attacker), then login; Client does not check state and sends its credentials in the body | constraint:C2, constraint:C3, constraint:C7, field:T4.Authorization, malformed:T4, unexpected:duplicate:AuthRequest | constraint:C2, constraint:C3, constraint:C7, field:T4.Authorization, malformed:T4, unexpected:duplicate:AuthRequest | yes |
| r3-14 | CLIENT_ID=msc-rp-lax | agent: home page, /login, correct credentials; lax client | none | none | yes |
| r3-15 | defaults | agent: scope edited by hand to 'openid email' in the authorization request, then login | unexpected:duplicate:AuthRequest | unexpected:duplicate:AuthRequest | yes |
| r3-16 | defaults | agent: complete login, then the callback URL reopened with an extra parameter foo=bar (same state and code) | unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | yes |
| r3-17 | defaults | agent: complete login, then the callback URL reopened without state; Client checks state and rejects it | constraint:C3, field:T3.state, unexpected:Error, unexpected:duplicate:Callback | constraint:C3, field:T3.state, unexpected:Error, unexpected:duplicate:Callback | yes |
| r3-18 | defaults | agent: /login, wrong password, then the correct one | none | none | yes |
| r3-19 | CHECK_STATE=0 | agent: complete login, then the callback URL reopened with the code replaced by hand (injected-code-77); Client does not check state and sends it, invalid_grant | constraint:C4, unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | constraint:C4, unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | yes |
| r3-20 | CLIENT_ID=msc-rp-lax | agent: /login abandoned on the Keycloak page, /login again (new state) and completed; lax client | missing:T2, missing:T3, missing:T4, missing:T5 | missing:T2, missing:T3, missing:T4, missing:T5 | yes |
| r3-21 | CLIENT_AUTH=post | agent: /login, correct credentials; Client sends its credentials in the body | field:T4.Authorization, malformed:T4 | field:T4.Authorization, malformed:T4 | yes |
| r3-22 | defaults | agent: response_type removed by hand from the authorization request; AS redirects with error invalid_request and the state | field:T1.response_type, malformed:T1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error, unexpected:duplicate:AuthRequest | field:T1.response_type, malformed:T1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error, unexpected:duplicate:AuthRequest | yes |
| r3-23 | CHECK_STATE=0 | agent: complete login, then /login again with the Keycloak session open (no form); Client does not check state | none | none | yes |
| r3-24 | defaults | agent: nonce value edited by hand in the authorization request, then login (the model does not compare nonce) | unexpected:duplicate:AuthRequest | unexpected:duplicate:AuthRequest | yes |
| r3-25 | defaults | agent: /login, correct credentials | none | none | yes |
| r3-26 | CHECK_STATE=0 | agent: complete login, then the callback URL opened in a new tab after the home page; Client does not check state, redeemed code sent again | unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | unexpected:Error, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest | yes |
| r3-27 | CLIENT_ID=msc-rp-lax | agent: lax client, redirect_uri edited by hand to https://localhost:5050/cb; AS redirects code and state there (TLS to the Client fails, not captured) | constraint:C1, missing:T3, missing:T4, missing:T5, unexpected:duplicate:AuthRequest | constraint:C1, missing:T3, missing:T4, missing:T5, unexpected:duplicate:AuthRequest | yes |
| r3-28 | defaults | agent: logout pages of Keycloak (captured at the start), then the state of the authorization request replaced by hand with x; Client checks state and rejects the callback | constraint:C2, constraint:C3, missing:T4, missing:T5, unexpected:Error, unexpected:duplicate:AuthRequest | constraint:C2, constraint:C3, missing:T4, missing:T5, unexpected:Error, unexpected:duplicate:AuthRequest | yes |
| r3-29 | CLIENT_ID=msc-rp-lax CHECK_STATE=0 | agent: /login, correct credentials; lax client that does not check state | none | none | yes |
| r3-30 | defaults | agent: home page, /login, correct credentials | none | none | yes |

Alert/no-alert agreement: 29 of 30; same violated constraints (C1-C7): 30 of 30; all findings equal to the annotation: 29 of 30; findings: 93 expected and reported, 1 reported but not expected, 0 expected but not reported.

| Finding | Expected and reported | Reported only | Expected only |
|---|---|---|---|
| constraint:C1 | 3 | 0 | 0 |
| constraint:C2 | 2 | 0 | 0 |
| constraint:C3 | 5 | 0 | 0 |
| constraint:C4 | 1 | 0 | 0 |
| constraint:C7 | 2 | 0 | 0 |
| field:T1.response_type | 1 | 0 | 0 |
| field:T3.code | 2 | 0 | 0 |
| field:T3.state | 4 | 0 | 0 |
| field:T4.Authorization | 3 | 0 | 0 |
| malformed:T1 | 1 | 0 | 0 |
| malformed:T3 | 2 | 0 | 0 |
| malformed:T4 | 3 | 0 | 0 |
| missing:T1 | 1 | 0 | 0 |
| missing:T2 | 6 | 0 | 0 |
| missing:T3 | 5 | 0 | 0 |
| missing:T4 | 9 | 0 | 0 |
| missing:T5 | 10 | 0 | 0 |
| unexpected:Error | 13 | 0 | 0 |
| unexpected:duplicate:AuthRequest | 10 | 1 | 0 |
| unexpected:duplicate:Callback | 5 | 0 | 0 |
| unexpected:duplicate:TokenRequest | 4 | 0 | 0 |
| value:T1.response_type | 1 | 0 | 0 |
