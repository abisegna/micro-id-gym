# Legitimate variants of the login on Keycloak 26 (Client built on Authlib)

12 variants, 5 runs each. Reference model, configuration of Phases 1 and 2, and MSC Checker unchanged.

| Variant | Allowed by | In the profile | Logins completed | Deviations reported by MSC Checker | Runs without alert |
|---|---|---|---|---|---|
| baseline | OIDC Core 3.1 | yes | [1] | none | 5/5 |
| pkce | RFC 7636: code_challenge and code_verifier, confidential Client | yes | [1] | none | 5/5 |
| extra-params | OIDC Core 3.1.2.1: prompt, max_age, ui_locales, login_hint | yes | [1] | none | 5/5 |
| wrong-password | user mistypes the password, then logs in | yes | [1] | none | 5/5 |
| abandoned-login | user starts a login, abandons it, and starts again | yes | [1] | missing:T2, missing:T3, missing:T4, missing:T5 | 0/5 |
| sso-second | second login with the session open at the IdP (OIDC Core 3.1.2.3) | yes | [2] | none | 5/5 |
| consent | consent screen before the authorization response (OIDC Core 3.1.2.4) | yes | [1] | missing:T2, unexpected:anomalous | 0/5 |
| userinfo | UserInfo request after the login (OIDC Core 5.3) | yes | [1] | none | 5/5 |
| refresh | refresh token grant after the login (RFC 6749 6) | yes | [1] | constraint:C5, constraint:C6, field:T4.code, field:T4.redirect_uri, malformed:T4, unexpected:duplicate:TokenRequest, unexpected:duplicate:TokenResponse, value:T4.grant_type | 0/5 |
| logout | RP-initiated logout after the login (OIDC RP-Initiated Logout 1.0) | yes | [1] | none | 5/5 |
| form-post | response_mode=form_post (OAuth 2.0 Form Post Response Mode) | no | [1] | malformed:T3, missing:T2 | 0/5 |
| public-pkce | public Client with PKCE (RFC 6749 2.1, RFC 7636) | no | [1] | field:T4.Authorization, malformed:T4 | 0/5 |

Inside the profile: 35/50 runs without alert (3 of 10 variants raise an alert).
Outside the profile: alert in 10/10 runs; reported deviations equal to the predicted ones in 5/5 runs with a prediction.
