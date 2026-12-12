# Extension of the population to 2017-2024 (pre-registration)

Written before any run of the new cases. Profile frozen at repository commit `1801266a`, MSC Logger jar SHA-256 prefix `9e8c4734152f4004`: the models and the jar are not changed for the new cases; a case that needs a requirement the frozen profile lacks is reported as such.

Listing: same script logic as `evaluation/list_candidates.py` (same eight ecosystems, same field and protocol terms), on github/advisory-database at commit `79f6eddb78` (2026-12-12), reviewed advisories published 2017-01-01 to 2024-12-31: 66 candidates (2025-2026 are in `CANDIDATES.md`).

Decision from the advisory text only. `include if runnable`: the text fits the criteria, but the affected and fixed releases may not run locally (old runtime, or a Client bound to one public IdP); the outcome is recorded either way. Every included case is attempted; a case that MSC Drawer does not detect is reported as not detected.

| # | Published | GHSA | CVE | Packages | Decision | Party | Predicted requirement | Note |
|---|---|---|---|---|---|---|---|---|
| 1 | 2017-10-24 | GHSA-fgmx-8h93-26fh | CVE-2012-6134 | omniauth-oauth2 | include if runnable | Client | C7 or C23 (OIDC model) | omniauth-oauth2: no state (old Ruby) |
| 2 | 2018-09-17 | GHSA-685w-vc84-wxcx | CVE-2014-8144 | doorkeeper | exclude | - | - | Doorkeeper vulnerable to Cross-site Request Forgery |
| 3 | 2018-10-18 | GHSA-qpwj-mvv7-v3m9 | CVE-2016-4464 | org.apache.cxf.fediz:fediz-spring, org.apache.cxf. | exclude | - | - | High severity vulnerability that affects org.apache.cxf.fediz:fediz-spring and org.apache. |
| 4 | 2019-01-04 | GHSA-4rm3-4mq4-mfwr | CVE-2018-20595 | org.hswebframework.web:hsweb-commons | exclude | - | - | Cross-Site Request Forgery (CSRF) in hswebframework.web:hsweb-commons |
| 5 | 2019-03-14 | GHSA-77rv-6vfw-x4gc | CVE-2019-3778 | org.springframework.security.oauth:spring-security | include | IdP | I1 | Spring Security OAuth: manipulated redirect_uri |
| 6 | 2019-03-25 | GHSA-vv4c-g6q7-p3q7 | CVE-2019-9837 | doorkeeper-openid_connect | include | IdP | I1 | doorkeeper-openid_connect: error response sent to an unregistered redirect_uri with prompt=none |
| 7 | 2019-06-13 | GHSA-mmf6-6597-3v6m | CVE-2019-11269 | org.springframework.security.oauth:spring-security | include | IdP | I1 | Spring Security OAuth: manipulated redirect_uri |
| 8 | 2020-01-24 | GHSA-p9cm-r7jg-8q3g | CVE-2016-9955 | simplesamlphp/simplesamlphp | include if runnable | Client | C23 (SAML model) | SimpleSAMLphp 1.14: invalid signature accepted (old PHP) |
| 9 | 2020-01-24 | GHSA-gp2m-7cfp-h6gf | CVE-2017-12873 | simplesamlphp/simplesamlphp | exclude | - | - | Incorrect persistent NameID generation in SimpleSAMLphp |
| 10 | 2020-01-31 | GHSA-w2pf-g6r8-pg22 | CVE-2019-20174 | auth0-lock | exclude | - | - | auth0-lock vulnerable to XSS via unsanitized placeholder property |
| 11 | 2021-05-24 | GHSA-grfp-q2mm-hfp6 | CVE-2020-15234 | github.com/ory/fosite | include | IdP | I1 | fosite: redirect URL compared case-insensitively |
| 12 | 2021-12-20 | GHSA-qqxw-m5fj-f7gv | CVE-2020-5233 | github.com/oauth2-proxy/oauth2-proxy | exclude | - | - | The pattern '/\domain.com' is not disallowed when redirecting, allowing for open redirect |
| 13 | 2022-02-07 | GHSA-ch68-7cf4-35vr | CVE-2022-23600 | github.com/fleetdm/fleet/v4 | include | Client | C8 (SAML model) | Fleet: SAML audience not verified |
| 14 | 2022-04-28 | GHSA-rvjg-gxwx-j5gf | CVE-2020-10734 | org.keycloak:keycloak-oidc-client-adapter-pom | exclude | - | - | OIDC Logout redirect in keycloak |
| 15 | 2022-05-13 | GHSA-8v26-3p83-mf2g | CVE-2019-1003098 | org.jenkins-ci.plugins:openid | exclude | - | - | Jenkins OpenID Plugin CSRF vulnerability |
| 16 | 2022-05-13 | GHSA-f5ch-36rg-vfcc | CVE-2017-7662 | org.apache.cxf.fediz:fediz-oidc | exclude | - | - | Cross-Site Request Forgery in Apache CXF Fediz |
| 17 | 2022-05-14 | GHSA-mmhr-3jr7-qj2p | CVE-2018-15121 | Auth0-ASPNET-Owin, auth0-aspnet | exclude | - | - | Auth0-ASPNET and Auth0-ASPNET-Owin vulnerable to Cross-Site Request Forgery |
| 18 | 2022-05-17 | GHSA-rv8h-p43r-4x5r | CVE-2013-4347 | oauth2 | exclude | - | - | SimpleGeo python-oauth2 vulnerable to the use of Insufficiently Random Values to generate  |
| 19 | 2022-05-17 | GHSA-4433-4cxq-vv73 | CVE-2013-4346 | oauth2 | exclude | - | - | SimpleGeo python-oauth2 does not check the nonce allowing replay attacks |
| 20 | 2022-05-24 | GHSA-phwv-crgp-9r69 | CVE-2019-10315 | org.jenkins-ci.plugins:github-oauth | include if runnable | Client | C7 or C23 (OIDC model) | Jenkins GitHub Authentication: state not managed; bound to GitHub as IdP |
| 21 | 2022-05-24 | GHSA-r5w3-pfq8-3r82 | CVE-2021-21678 | org.jenkins-ci.plugins:saml | exclude | - | - | Jenkins SAML Plugin allows bypassing CSRF protection for any URL |
| 22 | 2022-06-21 | GHSA-2m7h-86qq-fp4v | CVE-2022-31034 | github.com/argoproj/argo-cd, github.com/argoproj/a | exclude | - | - | Insecure entropy in Argo CD's PKCE/Oauth2/OIDC params |
| 23 | 2022-08-06 | GHSA-cc8c-26rj-v2vx | CVE-2016-3098 | administrate | exclude | - | - | administrate vulnerable to Cross-Site Request Forgery |
| 24 | 2022-08-30 | GHSA-4rg6-fm25-gc34 | CVE-2020-26938 | oauth2-server | exclude | - | - | oauth2-server through 3.1.1 vulnerable to Open Redirect |
| 25 | 2022-09-16 | GHSA-3pgj-pg6c-r5p7 | CVE-2022-36087 | oauthlib | exclude | - | - | OAuthLib vulnerable to DoS when attacker provides malicious IPV6 URI |
| 26 | 2022-09-16 | GHSA-8gw7-4j42-w388 | CVE-2022-36056 | github.com/sigstore/cosign | exclude | - | - | Cosign bundle can be crafted to successfully verify a blob even if the embedded rekorBundl |
| 27 | 2022-10-03 | GHSA-vh7g-p26c-j2cw | CVE-2022-39222 | github.com/dexidp/dex | include | IdP | to be stated before the first run | Dex: authorization code captured through an intercepted flow of a public client |
| 28 | 2022-11-04 | GHSA-5r3h-c3r7-9w4h | CVE-2022-33684 | pulsar-client | exclude | - | - | Apache Pulsar Disabled Certificate Validation for OAuth Client Credential Requests makes C |
| 29 | 2022-11-14 | GHSA-w8fp-3gwq-gxpw | CVE-2022-43693 | concrete5/concrete5 | exclude | - | - | Concrete CMS vulnerable to Cross-site Request Forgery |
| 30 | 2023-01-25 | GHSA-q9hr-j4rf-8fjc | CVE-2023-22482 | github.com/argoproj/argo-cd | exclude | - | - | JWT audience claim is not verified |
| 31 | 2023-01-26 | GHSA-96jv-c7m6-q43g | CVE-2023-24446 | org.jenkins-ci.plugins:openid | exclude | - | - | Cross-site request forgery vulnerability in Jenkins OpenID Plugin |
| 32 | 2023-01-26 | GHSA-685j-36qx-3vp2 | CVE-2023-24428 | org.jenkins-ci.plugins:bitbucket-oauth | include if runnable | Client | C7 or C23 (OIDC model) | Jenkins Bitbucket OAuth: no state; bound to Bitbucket as IdP |
| 33 | 2023-03-01 | GHSA-5fqv-mpj8-h7gm | CVE-2023-30797 | lemur | exclude | - | - | Lemur subject to insecure random generation |
| 34 | 2023-03-13 | GHSA-7r7x-4c4q-c4qf | CVE-2023-27490 | next-auth | include | Client | C7 | next-auth: state, nonce and PKCE checks skipped when the authorization URL is tampered |
| 35 | 2023-05-16 | GHSA-w88f-j9rc-h7v3 | CVE-2023-32996 | io.jenkins.plugins:miniorange-saml-sp | exclude | - | - | Jenkins SAML Single Sign On(SSO) Plugin missing permission checks |
| 36 | 2023-05-16 | GHSA-ghpm-mgf5-cv8q | CVE-2023-32995 | io.jenkins.plugins:miniorange-saml-sp | exclude | - | - | Jenkins SAML Single Sign On(SSO) Plugin Cross-Site Request Forgery vulnerability |
| 37 | 2023-05-16 | GHSA-xw6j-mq6v-pmv6 | CVE-2023-32991 | io.jenkins.plugins:miniorange-saml-sp | exclude | - | - | Jenkins SAML Single Sign On(SSO) Plugin Cross-Site Request Forgery vulnerability |
| 38 | 2023-05-16 | GHSA-3xf9-pgc2-mr9c | CVE-2023-32992 | io.jenkins.plugins:miniorange-saml-sp | exclude | - | - | Jenkins SAML Single Sign On(SSO) Plugin missing permission checks |
| 39 | 2023-05-16 | GHSA-7xgj-j9hp-c692 | CVE-2023-33006 | org.jenkins-ci.plugins:wso2id-oauth | exclude | - | - | Jenkins WSO2 Oauth Plugin cross-site request forgery vulnerability |
| 40 | 2023-06-21 | GHSA-77fw-rf4v-vfp9 | CVE-2017-16897 | passport-wsfed-saml2 | include | Client | C23 (SAML model) | passport-wsfed-saml2: signature bypass |
| 41 | 2023-06-21 | GHSA-5wrg-8fxp-cx9r | - | passport-wsfed-saml2 | include | Client | C23 (SAML model) | passport-wsfed-saml2: signature relocation |
| 42 | 2023-07-05 | GHSA-g8x5-p9qc-cf95 | CVE-2023-31999 | @fastify/oauth2 | include | Client | C23 (OIDC model) or C26 | @fastify/oauth2: one static state for all users |
| 43 | 2023-07-12 | GHSA-p756-66w2-35g7 | CVE-2023-37961 | org.jenkins-ci.plugins:assembla-auth | exclude | - | - | Jenkins Assembla Auth Plugin vulnerable to cross-site request forgery |
| 44 | 2023-07-26 | GHSA-cg6r-gqvc-r396 | CVE-2023-39153 | org.jenkins-ci.plugins:gitlab-oauth | include if runnable | Client | C7 or C23 (OIDC model) | Jenkins GitLab Authentication: no state; bound to GitLab as IdP |
| 45 | 2023-10-05 | GHSA-qw22-8w9r-864h | CVE-2023-36820 | io.micronaut.security:micronaut-security-oauth2 | include | Client | none in the frozen base profile (aud of the ID Token: extended model) | Micronaut: aud validation skipped |
| 46 | 2023-11-20 | GHSA-v64w-49xw-qq89 | CVE-2023-48309 | next-auth | exclude | - | - | Possible user mocking that bypasses basic authentication |
| 47 | 2023-12-18 | GHSA-cvg2-7c3j-g36j | CVE-2023-6134 | org.keycloak:keycloak-services | include if runnable | IdP | I1 | Keycloak: wildcard lets a forbidden scheme through in redirect_uri |
| 48 | 2023-12-18 | GHSA-rw54-6826-c8j5 | CVE-2023-50714 | yiisoft/yii2-authclient | include | Client | to be stated before the first run | yii2-authclient: PKCE verifier reuse / downgrade |
| 49 | 2023-12-18 | GHSA-w8vh-p74j-x9xp | CVE-2023-50708 | yiisoft/yii2-authclient | exclude | - | - | yii2-authclient vulnerable to possible timing attack on string comparison in OAuth1, OAuth |
| 50 | 2024-01-29 | GHSA-mrx3-gxjx-hjqj | CVE-2024-23647 | goauthentik.io | include | IdP | I7 or I9 | authentik: PKCE downgrade |
| 51 | 2024-02-17 | GHSA-c7vf-m394-m4x4 | CVE-2024-21495 | github.com/greenpau/caddy-security | exclude | - | - | Use of Insufficiently Random Values in github.com/greenpau/caddy-security |
| 52 | 2024-04-02 | GHSA-hhf8-f5w9-g6vh | CVE-2024-30173 | causal/oidc | exclude | - | - | OpenID Connect Authentication (oidc) Typo3 extension Authentication Bypass |
| 53 | 2024-05-15 | GHSA-7fjv-25q9-2w88 | - | laravel/socialite | exclude | - | - | State Guessing Vulnerability in laravel/socialite |
| 54 | 2024-05-15 | GHSA-h97c-qp24-439v | - | laravel/socialite | exclude | - | - | Insecure State Generation in laravel/socialite |
| 55 | 2024-05-17 | GHSA-9wrw-p9rm-r782 | - | onelogin/php-saml | exclude | - | - | onelogin/php-saml Improper signature validation on LogoutRequest/LogoutResponse. |
| 56 | 2024-05-21 | GHSA-6wqp-7g94-f69j | - | sensiolabs/connect | exclude | - | - | sensiolabs/connect has a Cross-Site Request Forgery Vulnerability |
| 57 | 2024-05-28 | GHSA-7wh8-jrq7-p27f | - | simplesamlphp/simplesamlphp | exclude | - | - | SimpleSAMLphp exposes credentials in session storage |
| 58 | 2024-06-12 | GHSA-wrvh-rcmr-9qfc | CVE-2024-34065 | @strapi/plugin-users-permissions | exclude | - | - | @strapi/plugin-users-permissions leaks 3rd party authentication tokens and authentication  |
| 59 | 2024-07-23 | GHSA-c2hf-vcmr-qjrf | CVE-2024-41178 | object_store | exclude | - | - | Apache Arrow Rust Object Store: AWS WebIdentityToken exposure in log files |
| 60 | 2024-08-21 | GHSA-4crf-28c7-v4gr | CVE-2024-6508 | github.com/openshift/console | exclude | - | - | Openshift Console insufficient entropy vulnerability |
| 61 | 2024-09-09 | GHSA-g4gc-rh26-m3p5 | CVE-2024-7260 | org.keycloak:keycloak-core | exclude | - | - | Keycloak Open Redirect vulnerability |
| 62 | 2024-10-02 | GHSA-49hx-9mm2-7675 | CVE-2024-47806 | org.jenkins-ci.plugins:oic-auth | include | Client | none in the frozen base profile (aud of the ID Token: extended model) | Jenkins oic-auth: aud not checked |
| 63 | 2024-10-02 | GHSA-8pjw-fff6-3mjv | CVE-2024-47807 | org.jenkins-ci.plugins:oic-auth | include | Client | none in the frozen base profile (iss of the ID Token: extended model) | Jenkins oic-auth: iss not checked |
| 64 | 2024-10-10 | GHSA-4gfw-wf7c-w6g2 | CVE-2024-9312 | github.com/ubuntu/authd | exclude | - | - | Authd allows attacker-controlled usernames to yield controllable UIDs |
| 65 | 2024-12-18 | GHSA-p7c9-8xx8-h74f | CVE-2024-56128 | org.apache.kafka:kafka_2.10, org.apache.kafka:kafk | exclude | - | - | Apache Kafka's SCRAM implementation Incorrectly Implements Authentication Algorithm |
| 66 | 2024-12-20 | GHSA-3q97-vjpp-c8rp | CVE-2024-56329 | joelbutcher/socialstream | exclude | - | - | Socialstream has a Potential Account Takeover Vulnerability in Social Account Linking Due  |

Included or to be attempted: 21 of 66. Excluded ones are not a check, by a Client or an IdP, of a field of a login message, or have no fixed release.
