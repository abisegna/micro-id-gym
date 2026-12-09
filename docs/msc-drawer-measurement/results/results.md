# Results: 40 new Clients, 4 scenarios x 5 runs

800 runs. MSC Checker jar SHA-256 `ea6bad3f111086b1…`, unchanged. Token request = a code-to-token event of the Client in the Keycloak event log (accepted, or rejected by the IdP).

| # | Client | Type | Version | state / nonce / PKCE sent | Client credentials | Token request after forged state | after removed state | C7 reported (forged / removed, of 5) | Conforming login completed | Conforming login: strict profile | relaxed profile |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 2 | requests-oauthlib | library | 2.0.0 | yes / no / no | Authorization header | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce | none |
| 4 | next-auth | library | 4.24.15 | yes / no / yes | Authorization header | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce | none |
| 5 | gethomepage/homepage | application | v2.9.1 | yes / yes / yes | Authorization header | no (none) | no (none) | 0 / 0 | yes | none | none |
| 6 | github.com/dghubble/gologin/v2 | library | v2.5.0 | yes / no / no | Authorization header | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce | none |
| 10 | Microsoft.AspNetCore.Authentication.OpenIdConnect | library | 11.0.1 | yes / yes / not recorded (PAR) (PAR) | no Authorization header (body) | no (none) | no (none) | 0 / 0 | yes | constraint:C3, constraint:C6, constraint:C7, field:T1.nonce, field:T1.redirect_uri, field:T1.response_type, field:T1.scope, field:T1.state, field:T4.Authorization, malformed:T1, malformed:T3, malformed:T4, missing:T2, unexpected:anomalous | constraint:C3, constraint:C6, constraint:C7, field:T1.redirect_uri, field:T1.response_type, field:T1.scope, malformed:T1, malformed:T3, missing:T2, unexpected:anomalous |
| 14 | omniauth_openid_connect | library | 0.8.2 | yes / yes / no | Authorization header | no (none) | no (none) | 0 / 0 | yes | none | none |
| 15 | openGym | application | v1.4.6 | yes / yes / yes | Authorization header | no (none) | no (none) | 0 / 0 | yes | unexpected:anomalous | unexpected:anomalous |
| 16 | mozilla-django-oidc | library | 5.0.2 | yes / yes / no | no Authorization header (body) | no (none) | no (none) | 0 / 0 | yes | field:T4.Authorization, malformed:T4 | none |
| 18 | grant | library | 5.4.24 | yes / yes / no | no Authorization header (body) | no (none) | no (none) | 0 / 0 | yes | field:T4.Authorization, malformed:T4 | none |
| 19 | RomM | application | 5.5.2 | yes / yes / yes | Authorization header | no (none) | no (none) | 0 / 0 | yes | none | none |
| 20 | github.com/goincremental/negroni-oauth2 | library | v0.0.0-20160817190200-5527e0c9ae56 | yes / no / no | Authorization header | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce | none |
| 21 | Nightingale | application | v9.4.0 | yes / no / no | Authorization header | yes (accepted) | yes (accepted) | 5 / 5 | yes | field:T1.nonce | none |
| 22 | org.mitre:openid-connect-client | library | 1.3.4 | yes / yes / no | Authorization header | no (none) | no (none) | 0 / 0 | yes | none | none |
| 23 | Gatus | application | v5.38.0 | yes / yes / no | Authorization header | no (none) | no (none) | 0 / 0 | yes | none | none |
| 24 | Microsoft.AspNetCore.Authentication.OAuth | library | 2.3.14 | yes / no / no | no Authorization header (body) | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce, field:T4.Authorization, malformed:T4 | none |
| 26 | knpuniversity/oauth2-client-bundle | library | v2.20.2 | yes / no / no | no Authorization header (body) | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce, field:T4.Authorization, malformed:T4 | none |
| 27 | linkding | application | v1.47.0 | yes / yes / yes | no Authorization header (body) | no (none) | no (none) | 0 / 0 | yes | field:T4.Authorization, malformed:T4 | none |
| 28 | omniauth-oauth2-generic | library | 0.2.8 | yes / no / no | Authorization header | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce | none |
| 29 | Wealthfolio | application | v3.13.1 | yes / yes / yes | Authorization header | no (none) | no (none) | 0 / 0 | yes | none | none |
| 30 | requests-oauth2client | library | 1.8.0 | yes / yes / yes | no Authorization header (body) | no (none) | no (none) | 0 / 0 | yes | field:T4.Authorization, malformed:T4 | none |
| 31 | beenuar/AiSOC | application | v24.4.0 | yes / yes / yes | no Authorization header (body) | no (none) | no (none) | 0 / 0 | yes | field:T4.Authorization, malformed:T4 | none |
| 33 | ellite/Wallos | application | v5.13.1 | yes / no / no | no Authorization header (body) | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce, field:T4.Authorization, malformed:T4 | none |
| 34 | github.com/go-pkgz/auth/provider | library | v1.31.0 | yes / no / yes | Authorization header | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce | none |
| 35 | nicotsx/zerobyte | application | v0.46.0 | yes / no / yes | Authorization header | no (none) | no (none) | 0 / 0 | 4/5 | field:T1.nonce, missing:T1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | missing:T1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error |
| 36 | org.glassfish.jersey.security:oauth2-client | library | 4.0.3 | yes / no / no | no Authorization header (body) | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce, field:T4.Authorization, malformed:T4 | none |
| 39 | CodeWithCJ/SparkyFitness | application | v1.13.2 | yes / no / yes | no Authorization header (body) | no (none) | no (none) | 0 / 0 | 4/5 | field:T1.nonce, field:T4.Authorization, malformed:T4, missing:T1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | missing:T1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error |
| 40 | jumbojett/openid-connect-php | library | v1.0.2 | yes / yes / no | Authorization header | yes (accepted) | yes (accepted) | 5 / 5 | yes | none | none |
| 41 | crocodilestick/Calibre-Web-Automated | application | v4.0.8 | yes / no / no | Authorization header | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce | none |
| 42 | gitlab-omniauth-openid-connect | library | 0.10.1 | yes / yes / no | Authorization header | no (none) | no (none) | 0 / 0 | yes | none | none |
| 43 | mayswind/ezbookkeeping | application | v2.2.0 | yes / no / no | Authorization header | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce | none |
| 44 | flask-oidc | library | 2.4.0 | yes / yes / no | no Authorization header (body) | no (none) | no (none) | 0 / 0 | yes | field:T4.Authorization, malformed:T4 | none |
| 49 | muety/wakapi | application | 2.19.0 | yes / no / no | Authorization header | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce | none |
| 51 | skyhook-io/radar | application | v1.23.1 | yes / no / no | Authorization header | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce | none |
| 52 | OpenIddict.Client.AspNetCore | library | 7.10.1 | yes / yes / not recorded (PAR) (PAR) | no Authorization header (body) | no (none) | no (none) | 0 / 0 | yes | constraint:C2, constraint:C3, constraint:C6, constraint:C7, field:T1.nonce, field:T1.redirect_uri, field:T1.response_type, field:T1.scope, field:T1.state, field:T4.Authorization, malformed:T1, malformed:T4, unexpected:anomalous | constraint:C2, constraint:C3, constraint:C6, constraint:C7, field:T1.redirect_uri, field:T1.response_type, field:T1.scope, malformed:T1, unexpected:anomalous |
| 54 | yiisoft/yii2-authclient | library | 2.2.19 | yes / yes / no | Authorization header | no (none) | no (none) | 0 / 0 | no | unexpected:Error | unexpected:Error |
| 55 | seanmorley15/AdventureLog | application | v0.14.0 | yes / no / no | Authorization header | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce | none |
| 56 | openid_connect_client | library | 0.1.6 | yes / yes / no | no Authorization header (body) | yes (accepted) | yes (accepted) | 5 / 5 | no | field:T4.Authorization, malformed:T4, unexpected:Error | unexpected:Error |
| 57 | FuzzyGrim/Yamtrack | application | v0.26.3 | yes / no / no | no Authorization header (body) | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce, field:T4.Authorization, malformed:T4 | none |
| 59 | AtalayaLabs/OxiCloud | application | v0.10.1 | yes / yes / yes | no Authorization header (body) | no (none) | no (none) | 0 / 0 | yes | field:T4.Authorization, malformed:T4 | none |
| 60 | fish.payara.security.connectors:security-connector-oauth2-client | library | 4.1.0 | yes / no / no | no Authorization header (body) | no (none) | no (none) | 0 / 0 | yes | field:T1.nonce, field:T4.Authorization, malformed:T4 | none |

## Counts (new Clients)

- Token request after a forged state: 3/40; after a removed state: 3/40; after either: 3/40.
- Of these, accepted by the IdP after a forged state: 3/40; after a removed state: 3/40.
- Login completed after a forged state (at least one run): 1/40; after a removed state: 1/40.
- Sends state: 40/40; nonce: 20/40; PKCE: 12/40 (PAR Clients: 2, PKCE not recorded).
- Conforming login completed: 36/40.
- Predictions that held: 40/40.
- H1 (no deviation in a conforming login, strict profile): 40/200 runs; Clients with no item in any conforming run: strict 8/40, relaxed 33/40.
- H2: 790/800 runs. H3: 800/800 runs.

Clients with a token request after a forged or removed state:

- 21 Nightingale (v9.4.0): forged yes (accepted), removed yes (accepted); prediction: token request expected; login completed after forged state in 5/5 runs, after removed state in 5/5.
- 40 jumbojett/openid-connect-php (v1.0.2): forged yes (accepted), removed yes (accepted); prediction: token request expected; login completed after forged state in 0/5 runs, after removed state in 0/5.
- 56 openid_connect_client (0.1.6): forged yes (accepted), removed yes (accepted); prediction: token request expected; login completed after forged state in 0/5 runs, after removed state in 0/5.

Predictions that did not hold:

- none
