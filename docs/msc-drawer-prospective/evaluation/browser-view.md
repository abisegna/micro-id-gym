# Prospective test: report on the browser-visible part of the 80 runs (analysis added after the runs)

Token request: a code-to-token event in the event log of the IdP.

| Report on the browser-visible part | Runs | with a token request | without | Client and scenario | Conclusive |
|---|---|---|---|---|---|
| constraint:C3, field:T1.nonce | 5 | 0 | 5 | hedgedoc state-forged | yes |
| constraint:C3, field:T1.nonce, field:T3.state | 5 | 0 | 5 | hedgedoc state-removed | yes |
| constraint:C3, field:T1.nonce, field:T3.state, unexpected:Error | 10 | 0 | 10 | traefik-forward-auth state-removed; vouch-proxy state-removed | yes |
| constraint:C3, field:T1.nonce, field:T3.state, unexpected:Error, unexpected:anomalous | 5 | 5 | 0 | gatekeeper state-removed (token request) | yes |
| constraint:C3, field:T1.nonce, unexpected:Error | 5 | 0 | 5 | traefik-forward-auth state-forged | yes |
| constraint:C3, field:T1.nonce, unexpected:Error, unexpected:anomalous | 5 | 5 | 0 | gatekeeper state-forged (token request) | yes |
| constraint:C3, field:T1.nonce, unexpected:anomalous | 5 | 0 | 5 | vouch-proxy state-forged | yes |
| constraint:C4, field:T1.nonce, field:T3.code, malformed:T3 | 5 | 0 | 5 | hedgedoc code-removed | yes |
| constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, unexpected:Error | 5 | 5 | 0 | traefik-forward-auth code-removed (token request) | yes |
| constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, unexpected:Error, unexpected:anomalous | 5 | 0 | 5 | gatekeeper code-removed | yes |
| constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, unexpected:anomalous | 5 | 5 | 0 | vouch-proxy code-removed (token request) | yes |
| field:T1.nonce | 10 | 10 | 0 | hedgedoc conforming (token request); traefik-forward-auth conforming (token request) | yes |
| field:T1.nonce, unexpected:anomalous | 10 | 10 | 0 | gatekeeper conforming (token request); vouch-proxy conforming (token request) | yes |

- The report on the browser-visible part is conclusive on the token request in 80/80 runs.
