# The 15 Clients already tested (not among the new Clients)

Copied from the recorded results of the earlier experiments; nothing was run again. "Token request" = a code-to-token
event of the Client in the Keycloak event log of those runs. Same Keycloak 26.4.0, same harness, same scenarios.

| Client | Version(s) | Source | Token request after forged state | after removed state | C7 reported |
|---|---|---|---|---|---|
| oauth2-proxy | 7.9.0 | S3.5, `msc-drawer-conformance-apps/evaluation/apps-results.md` | no | no | no |
| Grafana | 12.0.0 | S3.5, same file | no | no | no |
| Gitea | 1.24 | S3.5, same file | no | no | no |
| openid-client | 6.9.1 | S3.5, same file | no | no | no |
| passport-openidconnect | 0.1.2 | S3.5, same file | no | no | no |
| express-openid-connect | 2.20.2 | S3.5, same file | no | no | no |
| passport-oauth2 | 1.8.0 | S3.5, same file | yes (accepted) | yes (accepted) | forged: yes; removed: no (as recorded) |
| HedgeDoc | 1.12.3 | S3.10, `msc-drawer-prospective/evaluation/prospective-results.md` | no | no | no |
| Vouch Proxy | 0.51.0 | S3.10, same file | no | no | no |
| traefik-forward-auth | 2.2.0 | S3.10, same file | no | no | no |
| Gatekeeper | 5.1.0 / 5.2.0-rc2 | S3.10, same file; `msc-drawer-prospective-gatekeeper-5.2.0-rc2/evaluation/prospective-results.md` | 5.1.0: yes (rejected by the IdP); 5.2.0-rc2: no | 5.1.0: yes (rejected by the IdP); 5.2.0-rc2: no | 5.1.0: yes; 5.2.0-rc2: no |
| fastapi-sso | 0.18.0 (CVE-2025-14546) / 0.19.0 | S3.11, `msc-drawer-known-cves/evaluation/cve-results.md` | 0.18.0: yes (accepted); 0.19.0: no | 0.18.0: yes (accepted); 0.19.0: no | 0.18.0: yes; 0.19.0: no |
| Authlib | 1.6.5 / 1.6.6 | S3.11, `authlib-results.md` | no | no | no |
| better-auth | 1.6.1 / 1.6.2 | S3.11, `ba-results.md` (default), `ba-cookie-results.md` and `ba-fixed-results.md` (state in a cookie) | default: no; state in a cookie, 1.6.1: yes (accepted); 1.6.2: no | no | state in a cookie, 1.6.1, forged: yes |
| python-social-auth | 6.1.1 / 6.2.0 | S3.11, `social-auth-results.md` | not measured (code scenarios only) | not measured | — |

The vulnerable versions of S3.11 were chosen because of their advisories, so these rows are not a sample: they are
kept separate from the new Clients and are only added to the counts "on all 55" where stated.
