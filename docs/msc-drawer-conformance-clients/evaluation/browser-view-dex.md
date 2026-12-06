# Whole trace vs browser-visible part on the runs with third-party Clients

Question: does the report tell whether the Client sent a token request (recorded in the log of the Client)?

| Report on the browser-visible part | Runs | with a token request | without | Scenarios | Conclusive |
|---|---|---|---|---|---|
| constraint:C3 | 5 | 5 | 0 | requests-oauthlib-nostate-state-forged | yes |
| constraint:C3, field:T3.state | 10 | 5 | 5 | mozilla-django-oidc-state-removed; requests-oauthlib-nostate-state-removed | no |
| constraint:C3, field:T3.state, unexpected:Error | 10 | 0 | 10 | authlib-state-removed; requests-oauthlib-state-removed | yes |
| constraint:C3, unexpected:Error | 15 | 0 | 15 | authlib-state-forged; mozilla-django-oidc-state-forged; requests-oauthlib-state-forged | yes |
| constraint:C4, field:T3.code, malformed:T3 | 5 | 0 | 5 | mozilla-django-oidc-code-removed | yes |
| constraint:C4, field:T3.code, malformed:T3, unexpected:Error | 10 | 0 | 10 | authlib-code-removed; requests-oauthlib-code-removed | yes |
| none | 20 | 20 | 0 | authlib-conforming; mozilla-django-oidc-conforming; mozilla-django-oidc-default-conforming; requests-oauthlib-conforming | yes |

- Whole trace: T4 present or missing agrees with the log of the Client in 75/75 runs.
- Browser-visible part: the report is conclusive on the token request in 65/75 runs and inconclusive in 10.
