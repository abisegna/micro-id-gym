# Response of the Client to the callback and token request (keycloak)

| Client | Response to the callback | Runs | with a token request | without | Scenarios |
|---|---|---|---|---|---|
| authlib | 200 | 5 | 5 | 0 | authlib-conforming |
| authlib | 400 | 15 | 0 | 15 | authlib-code-removed; authlib-state-forged; authlib-state-removed |
| mozilla-django-oidc | 302 -> /done | 10 | 10 | 0 | mozilla-django-oidc-conforming; mozilla-django-oidc-default-conforming |
| mozilla-django-oidc | 302 -> /failed | 10 | 0 | 10 | mozilla-django-oidc-code-removed; mozilla-django-oidc-state-removed |
| mozilla-django-oidc | 400 | 5 | 0 | 5 | mozilla-django-oidc-state-forged |
| requests-oauthlib | 200 | 15 | 15 | 0 | requests-oauthlib-conforming; requests-oauthlib-nostate-state-forged; requests-oauthlib-nostate-state-removed |
| requests-oauthlib | 400 | 15 | 0 | 15 | requests-oauthlib-code-removed; requests-oauthlib-state-forged; requests-oauthlib-state-removed |

- Within each Client, the response to the callback determines the token request in 75/75 runs.
- Responses that mean opposite outcomes for different Clients: none.
