# Live scenarios on Keycloak 26 with Clients built on third-party OIDC libraries

15 scenarios, 5 runs each, 75 runs. Reference model and configuration of Phases 1 and 2: those of the Keycloak evaluation, unchanged. Outcome: read from the log of the Client, without MSC Checker.

| Scenario | Runs | Outcome in the Client log | Deviations reported by MSC Checker | Runs equal to the expected deviations |
|---|---|---|---|---|
| authlib-conforming | 5 | token request 200; callback completed | none | 5/5 |
| authlib-state-forged | 5 | callback rejected MismatchingStateError | constraint:C3, missing:T4, missing:T5, unexpected:Error | 5/5 |
| authlib-state-removed | 5 | callback rejected MismatchingStateError | constraint:C3, field:T3.state, missing:T4, missing:T5, unexpected:Error | 5/5 |
| authlib-code-removed | 5 | callback rejected MissingCodeException | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error | 5/5 |
| requests-oauthlib-conforming | 5 | token request 200; callback completed | none | 5/5 |
| requests-oauthlib-state-forged | 5 | callback rejected MismatchingStateError | constraint:C3, missing:T4, missing:T5, unexpected:Error | 5/5 |
| requests-oauthlib-state-removed | 5 | callback rejected MismatchingStateError | constraint:C3, field:T3.state, missing:T4, missing:T5, unexpected:Error | 5/5 |
| requests-oauthlib-code-removed | 5 | callback rejected MissingCodeError | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error | 5/5 |
| mozilla-django-oidc-conforming | 5 | token request 200; callback completed | none | 5/5 |
| mozilla-django-oidc-state-forged | 5 | no log line | constraint:C3, missing:T4, missing:T5, unexpected:Error | 5/5 |
| mozilla-django-oidc-state-removed | 5 | callback rejected login-failure | constraint:C3, field:T3.state, missing:T4, missing:T5 | 0/5 |
| mozilla-django-oidc-code-removed | 5 | callback rejected login-failure | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5 | 0/5 |
| requests-oauthlib-nostate-state-forged | 5 | token request 200; callback completed | constraint:C3, constraint:C7 | 5/5 |
| requests-oauthlib-nostate-state-removed | 5 | token request 200; callback completed | constraint:C3, constraint:C7, field:T3.state | 5/5 |
| mozilla-django-oidc-default-conforming | 5 | token request 200; callback completed | field:T4.Authorization, malformed:T4 | 5/5 |

| Agreement check | Runs in agreement / runs |
|---|---|
| C7 reported iff the Client log shows a successful token request after a forged or removed state | 75/75 |
| T4 missing iff the Client log shows no token request | 75/75 |
| Reported deviations equal to those expected | 65/75 |
