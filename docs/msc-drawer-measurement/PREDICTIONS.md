# Predictions (Phase 1.3), fixed before the first MSC Checker run

One row per included Client. Default prediction of PROTOCOL.md: no token request after a forged or removed `state`.
Where the documentation or the code at the pinned version says otherwise, the Client's PREDICTION.md says so, with
the reference. Details (state, nonce, PKCE, client credentials, references): `clients/<slug>/PREDICTION.md`.

Hypotheses H1-H3 of S3.5, unchanged:

- H1: in a conforming login, MSC Checker reports no deviation.
- H2: C7 is reported exactly in the runs whose IdP log shows a successful code-to-token exchange after a forged or removed `state`.
- H3: T4 is reported missing exactly in the runs whose IdP log shows no code-to-token event.

| # | Client | Type | Folder | After a forged or removed state |
|---|---|---|---|---|
| 2 | requests-oauthlib | library | `requests-oauthlib` | no token request |
| 4 | next-auth | library | `next-auth` | no token request |
| 5 | gethomepage/homepage | application | `homepage` | no token request |
| 6 | github.com/dghubble/gologin/v2 | library | `dghubble-gologin-v2` | no token request |
| 10 | microsoft-aspnetcore-authentication-open | library | `microsoft-aspnetcore-authentication-open` | no token request |
| 14 | omniauth_openid_connect | library | `omniauth-openid-connect` | no token request |
| 15 | openGym | application | `opengym` | no token request |
| 16 | mozilla-django-oidc | library | `mozilla-django-oidc` | no token request |
| 18 | grant | library | `grant` | no token request |
| 19 | RomM | application | `romm` | no token request |
| 20 | github.com/goincremental/negroni-oauth2 | library | `goincremental-negroni-oauth2` | no token request |
| 21 | Nightingale | application | `nightingale` | token request expected |
| 22 | org.mitre:openid-connect-client | library | `org-mitre-openid-connect-client` | no token request |
| 23 | Gatus | application | `gatus` | no token request |
| 24 | Microsoft.AspNetCore.Authentication.OAuth | library | `microsoft-aspnetcore-authentication-oaut` | no token request |
| 26 | knpuniversity/oauth2-client-bundle | library | `knpuniversity-oauth2-client-bundle` | no token request |
| 27 | linkding | application | `linkding` | no token request |
| 28 | omniauth-oauth2-generic | library | `omniauth-oauth2-generic` | no token request |
| 29 | Wealthfolio | application | `wealthfolio` | no token request |
| 30 | requests-oauth2client | library | `requests-oauth2client` | no token request |
| 31 | beenuar/AiSOC | application | `aisoc` | no token request |
| 33 | ellite/Wallos | application | `wallos` | no token request |
| 34 | github.com/go-pkgz/auth/provider | library | `go-pkgz-auth-provider` | no token request |
| 35 | nicotsx/zerobyte | application | `zerobyte` | no token request |
| 36 | org.glassfish.jersey.security:oauth2-client | library | `org-glassfish-jersey-security-oauth2-cli` | no token request |
| 39 | CodeWithCJ/SparkyFitness | application | `sparkyfitness` | no token request |
| 40 | jumbojett/openid-connect-php | library | `jumbojett-openid-connect-php` | token request expected |
| 41 | crocodilestick/Calibre-Web-Automated | application | `calibre-web-automated` | no token request |
| 42 | gitlab-omniauth-openid-connect | library | `gitlab-omniauth-openid-connect` | no token request |
| 43 | mayswind/ezbookkeeping | application | `ezbookkeeping` | no token request |
| 44 | flask-oidc | library | `flask-oidc` | no token request |
| 49 | muety/wakapi | application | `wakapi` | no token request |
| 51 | skyhook-io/radar | application | `radar` | no token request |
| 52 | OpenIddict.Client.AspNetCore | library | `openiddict-client-aspnetcore` | no token request |
| 54 | yiisoft/yii2-authclient | library | `yiisoft-yii2-authclient` | no token request |
| 55 | seanmorley15/AdventureLog | application | `adventurelog` | no token request |
| 56 | openid_connect_client | library | `openid-connect-client` | token request expected |
| 57 | FuzzyGrim/Yamtrack | application | `yamtrack` | no token request |
| 59 | AtalayaLabs/OxiCloud | application | `oxicloud` | no token request |
| 60 | fish-payara-security-connectors-security | library | `fish-payara-security-connectors-security` | no token request |

40 Clients: 37 with the default prediction, 3 where the code says a token request is sent.
