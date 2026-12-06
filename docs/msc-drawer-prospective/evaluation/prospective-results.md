# Prospective test: logins on Keycloak 26 with unmodified applications not used before

4 Clients, 4 scenarios, 5 runs each, 80 runs. Outcome: read from the event log of Keycloak.

| Client | Scenario | Code-to-token events in the IdP log | Response to the callback | Deviations reported by MSC Checker |
|---|---|---|---|---|
| hedgedoc | conforming | CODE_TO_TOKEN | 302 /auth/oauth2/callback -> / | field:T1.nonce, field:T4.Authorization, malformed:T4 |
| hedgedoc | state-forged | none | 302 /auth/oauth2/callback -> / | constraint:C3, field:T1.nonce, missing:T4, missing:T5 |
| hedgedoc | state-removed | none | 302 /auth/oauth2/callback -> / | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5 |
| hedgedoc | code-removed | none | 302 /auth/oauth2/callback -> /realms/msc-study/protocol/openid-connect/auth | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T4, missing:T5 |
| vouch-proxy | conforming | CODE_TO_TOKEN | 302 /auth -> /auth/4HRi56ftZF3PyRjQDgJQsQzuX88qM0b/ / 302 /auth -> /auth/6i1c4Raa4xEf4XjM7OrUKzHrzGWpaHt/ / 302 /auth -> /auth/gcGxQmoafgHXq8N7QRGkQFKekjLMh/ / 302 /auth -> /auth/mxFauHZNHzxs5eovS2eiJ0E2OZX7rtX/ / 302 /auth -> /auth/qNNDPWabhf3xERHY580vxe0rFFTyxg3/ | field:T1.nonce, unexpected:anomalous |
| vouch-proxy | state-forged | none | 302 /auth -> /auth/attacker-chosen-state/ | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:anomalous |
| vouch-proxy | state-removed | none | 400 /auth | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error |
| vouch-proxy | code-removed | CODE_TO_TOKEN_ERROR | 302 /auth -> /auth/3kKWO2N1I2V2dmeZQPJNXvIFFwuSxaHh/ / 302 /auth -> /auth/H59E1I6EN1kKP4VpgNCJ94x0t2ijzWR/ / 302 /auth -> /auth/NferrT4AzIuN9wv2ozPxLkFqSVa4DJOg/ / 302 /auth -> /auth/Yt9JKRqkGfyYzSNns3c6tSRTHwdm4/ / 302 /auth -> /auth/yyj5rWpatQoOEBjtIiPQrP6nWV6HPNT/ | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T5, unexpected:Error, unexpected:anomalous |
| gatekeeper | conforming | CODE_TO_TOKEN | 303 /oauth/callback -> / | field:T1.nonce, unexpected:anomalous |
| gatekeeper | state-forged | CODE_TO_TOKEN_ERROR, CODE_TO_TOKEN_ERROR | 403 /oauth/callback | constraint:C3, constraint:C6, constraint:C7, field:T1.nonce, field:T4.Authorization, field:T4.redirect_uri, malformed:T4, missing:T5, unexpected:Error, unexpected:anomalous, unexpected:duplicate:TokenRequest |
| gatekeeper | state-removed | CODE_TO_TOKEN_ERROR, CODE_TO_TOKEN_ERROR | 403 /oauth/callback | constraint:C3, constraint:C6, constraint:C7, field:T1.nonce, field:T3.state, field:T4.Authorization, field:T4.redirect_uri, malformed:T4, missing:T5, unexpected:Error, unexpected:anomalous, unexpected:duplicate:TokenRequest |
| gatekeeper | code-removed | none | 400 /oauth/callback | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error, unexpected:anomalous |
| traefik-forward-auth | conforming | CODE_TO_TOKEN | 307 /_oauth -> / | field:T1.nonce |
| traefik-forward-auth | state-forged | none | 401 /_oauth | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error |
| traefik-forward-auth | state-removed | none | 401 /_oauth | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error |
| traefik-forward-auth | code-removed | CODE_TO_TOKEN_ERROR | 503 /_oauth | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T5, unexpected:Error |

| Check fixed before the runs | Runs in agreement / runs |
|---|---|
| H1: no deviation reported in a conforming login | 0/20 |
| H2: C7 reported iff the IdP log shows a successful code-to-token exchange after a forged or removed state | 70/80 |
| H3: T4 missing iff the IdP log shows no code-to-token event | 80/80 |
