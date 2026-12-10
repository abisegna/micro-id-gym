# Screening of the 231 candidates

Counts: include 14, uncertain 8, exclude 205, development 4 (total 231).

Criteria (a)-(d) as pre-registered; decisions taken from the advisory text (summary, details, affected, references) only.

| # | GHSA | Package | Decision | Criterion failed | Reason | Affected / fixed versions | Scenario of the advisory |
|---|---|---|---|---|---|---|---|
| 1 | GHSA-237r-r8m4-4q88 | guzzlehttp/oauth-subscriber | exclude | b | OAuth 1.0 nonce entropy when signing outgoing requests; no check of a login message. |  |  |
| 2 | GHSA-v4mq-x674-ff73 | aws-cdk-lib | exclude | a | CDK custom resource TLS setting when fetching IdP thumbprints; not a login client. |  |  |
| 3 | GHSA-qjw6-xvrm-5f2h | io.jenkins.plugins:atlassian-bitbucket-server-integration | exclude | b | Jenkins CSRF exemption too permissive; not a protocol field check. |  |  |
| 4 | GHSA-36h8-r92j-w9vw | SPID.AspNetCore.Authentication | uncertain | c | SP accepts SAML Response with bypassed signature verification, but the library targets the SPID federation; advisory does not say a generic SAML IdP can be configured. | SPID.AspNetCore.Authentication < 3.4.0 (last affected 3.3.0); fixed 3.4.0 | Attacker crafts a SAML Response whose signature check is bypassed and impersonates any user. |
| 5 | GHSA-vq63-8f72-f486 | CIE.AspNetCore.Authentication | uncertain | c | SP accepts SAML Response with bypassed signature verification, but the library targets the CIE federation; advisory does not say a generic SAML IdP can be configured. | CIE.AspNetCore.Authentication < 2.1.0 (last affected 2.0.4); fixed 2.1.0 | Attacker crafts a SAML Response whose signature check is bypassed and impersonates any user. |
| 6 | GHSA-pwhh-q4h6-w599 | spotipy | exclude | b | Token cache file permissions. |  |  |
| 7 | GHSA-6chf-hhqf-749c | drupal/oauth2_client | uncertain | a | Advisory only says "CSRF" in an OAuth2 client module; neither the vulnerable request nor whether it is a user login is stated. | drupal/oauth2_client < 4.1.3; fixed 4.1.3 | Advisory gives no scenario beyond a generic CSRF. |
| 8 | GHSA-4pc9-x2fx-p7vj | @cloudflare/workers-oauth-provider | exclude | a | Authorization server (workers-oauth-provider) redirect_uri validation. |  |  |
| 9 | GHSA-c37v-3c8w-crq8 | zotregistry.dev/zot | exclude | b | Client secret written to logs. |  |  |
| 10 | GHSA-9g4j-v8w5-7x42 | goauthentik.io | exclude | b | Deactivated-user status not checked after source login; no protocol field. |  |  |
| 11 | GHSA-xph5-278p-26qx | @lobehub/chat | exclude | a | Open redirect in the OIDC provider side of lobe-chat. |  |  |
| 12 | GHSA-p8hw-rfjg-689h | github.com/canonical/lxd | exclude | b | CSRF with client certificates in LXD-UI. |  |  |
| 13 | GHSA-6q7m-p8cc-998r | github.com/mattermost/mattermost/server/v8, github.com/mattermost/mattermost-server | exclude | b | Missing team-join authorization on data carried in state; attacker uses own flow, no message acceptance flaw. |  |  |
| 14 | GHSA-ghfh-fmx4-26h8 | github.com/openbao/openbao | exclude | a | Audit log leak in OpenBao (issuer side). |  |  |
| 15 | GHSA-m732-5p4w-x69g | hono | exclude | a | Bearer-JWT middleware (resource server) audience check. |  |  |
| 16 | GHSA-c2jp-c369-7pvx | fastmcp | exclude | a | FastMCP acting as authorization server/proxy. |  |  |
| 17 | GHSA-38jw-g2qx-4286 | kubevirt.io/kubevirt | exclude | b | mTLS CN check in Kubernetes aggregation layer. |  |  |
| 18 | GHSA-3x39-62h4-f8j6 | github.com/mattermost/mattermost/server/v8, github.com/mattermost/mattermost-server | include | - | Mattermost OIDC login fails to properly validate the OAuth state token. | mattermost-server 10.5.0-<10.5.13, 10.11.0-<10.11.5, 10.12.0-<10.12.2, 11.0.0-<11.0.4 (and server/v8 pseudo-versions); fixed 10.5.13, 10.11.5, 10.12.2, 11.0.4 | Attacker with team-creation rights, controlling two SSO users, manipulates the OIDC completion data/state to take over another account. |
| 19 | GHSA-r77h-rpp9-w2xm | spotipy | exclude | b | XSS in local callback page. |  |  |
| 20 | GHSA-5j53-63w8-8625 | fastapi-users | include | - | OAuth state JWT not bound to the initiating session (login CSRF / account linking). | fastapi-users < 15.0.2; fixed 15.0.2 | Attacker starts a flow, obtains a valid state and the callback URL, and sends it to the victim, whose session gets the attacker's OAuth account (1-click takeover via linking). |
| 21 | GHSA-hp6r-r9vc-q8wx | fastapi-sso | development | d | Development CVE (fastapi-sso). |  |  |
| 22 | GHSA-fg6f-75jq-6523 | authlib | development | d | Development CVE (Authlib). |  |  |
| 23 | GHSA-59jp-pj84-45mr | github.com/sigstore/fulcio | exclude | a | Fulcio (certificate issuer) SSRF. |  |  |
| 24 | GHSA-whqx-f9j3-ch6m | github.com/sigstore/cosign/v3, github.com/sigstore/cosign/v2 | exclude | b | Cosign Rekor entry verification. |  |  |
| 25 | GHSA-j8hf-cp34-g4j7 | d7y.io/dragonfly/v2 | exclude | b | Unauthenticated API. |  |  |
| 26 | GHSA-hm8f-75xx-w2vr | sigstore | uncertain | a | Missing state check, but the client is the sigstore-python signing CLI, not an application logging users in. | sigstore < 4.2.0; fixed 4.2.0 | A man-in-the-middle returns the response of an attacker-created authentication request, so the user signs with the attacker's identity. |
| 27 | GHSA-6whj-7qmg-86qj | khoj | exclude | c | Notion-only integration callback; no fixed release in ranges. |  |  |
| 28 | GHSA-7rcp-mxpq-72pj | openclaw | exclude | c | Chutes-provider manual login flow only. |  |  |
| 29 | GHSA-qmjj-p7m9-wjrv | @actual-app/sync-server | exclude | b | Missing authorization on sync endpoints. |  |  |
| 30 | GHSA-45m3-398w-m2m9 | github.com/OliveTin/OliveTin | exclude | b | DoS from concurrent map writes. |  |  |
| 31 | GHSA-fcrh-fqxh-6fx6 | idno/known | exclude | b | SSRF / CSRF bypass unrelated to login protocol. |  |  |
| 32 | GHSA-6g25-pc82-vfwp | openclaw | exclude | c | Anthropic-OAuth-only flow; PKCE verifier leaked via state, not an acceptance check. |  |  |
| 33 | GHSA-pr34-2v5x-6qjq | github.com/zitadel/zitadel, github.com/zitadel/zitadel/v2 | exclude | a | XSS in ZITADEL (IdP). |  |  |
| 34 | GHSA-9h33-g3ww-mqff | github.com/pocket-id/pocket-id/backend | exclude | a | IdP (Pocket ID) redirect_uri validation. |  |  |
| 35 | GHSA-qh6q-598w-w6m2 | github.com/pocket-id/pocket-id/backend | exclude | a | IdP (Pocket ID) token endpoint code/client binding. |  |  |
| 36 | GHSA-wg9x-qfgw-pxhj | @feathersjs/authentication-oauth | include | - | OAuth callback accepts a forged profile from the query string when no state/session exists. | @feathersjs/authentication-oauth 5.0.0-<5.0.42 (last affected 5.0.41); fixed 5.0.42 | Unauthenticated attacker sends a GET to /oauth/:provider/callback with a forged profile in the query and receives a JWT for an existing user. |
| 37 | GHSA-2cjm-2gwv-m892 | parse-server | exclude | a | Server-side validation of provider access tokens (token validator), not a browser login. |  |  |
| 38 | GHSA-3q28-qjrv-qr39 | github.com/steveiliop56/tinyauth | exclude | a | IdP (Tinyauth) authorize endpoint TOTP bypass. |  |  |
| 39 | GHSA-pf93-j98v-25pv | ha-mcp | exclude | b | XSS in consent form. |  |  |
| 40 | GHSA-xg2q-62g2-cvcm | github.com/steveiliop56/tinyauth | exclude | a | IdP (Tinyauth) token endpoint code/client binding. |  |  |
| 41 | GHSA-4v26-v6cg-g6f9 | robrichards/xmlseclibs | exclude | b | AES-GCM tag length in XML decryption primitive; no protocol field check. |  |  |
| 42 | GHSA-r353-4845-pr5p | simplesamlphp/xml-security | exclude | b | AES-GCM tag length in XML decryption primitive; no protocol field check. |  |  |
| 43 | GHSA-5h2m-4q8j-pqpj | fastmcp | exclude | a | FastMCP OAuth proxy acting as token issuer. |  |  |
| 44 | GHSA-m344-f55w-2m6j | authlib | uncertain | c | RP fails open on at_hash/c_hash with unknown alg, but needs hybrid/implicit flow and an ID Token with an unrecognised alg, which a generic provider would not issue. | authlib < 1.6.9 (last affected 1.6.8); fixed 1.6.9 | Attacker supplies an ID Token with an unrecognised alg header so at_hash/c_hash checks pass, enabling token substitution. |
| 45 | GHSA-hwqm-qvj9-4jr2 | github.com/russellhaering/gosaml2 | exclude | b | Panic (DoS) in AES-CBC decryption. |  |  |
| 46 | GHSA-pcgw-qcv5-h8ch | github.com/russellhaering/gosaml2 | exclude | b | Unsigned SAML LogoutRequest accepted: logout, not a login message. |  |  |
| 47 | GHSA-69fq-xp46-6x23 | github.com/aquasecurity/trivy, aquasecurity/trivy-action, aquasecurity/setup-trivy | exclude | b | Supply-chain compromise. |  |  |
| 48 | GHSA-vpgc-2f6g-7w7x | n8n | exclude | a | OAuth for stored credentials (API access), not user login; non-default flag. |  |  |
| 49 | GHSA-7q7g-x6vg-xpc3 | github.com/openbao/openbao | exclude | b | Missing user confirmation in direct callback mode; no field check. |  |  |
| 50 | GHSA-rf88-776r-rcq9 | saloonphp/saloon | exclude | b | Insecure deserialization. |  |  |
| 51 | GHSA-4wwr-7h7c-chqr | wwbn/avideo | exclude | b | Admin CSRF. |  |  |
| 52 | GHSA-rww4-4w9c-7733 | fastmcp | exclude | a | FastMCP OAuth proxy (authorization server) consent. |  |  |
| 53 | GHSA-9q5m-jfc4-wc92 | github.com/steveiliop56/tinyauth | exclude | b | Race condition on shared PKCE/token fields; not a missing field check. |  |  |
| 54 | GHSA-whv5-4q2f-q68g | devcode-it/openstamanager | exclude | b | Insecure deserialization. |  |  |
| 55 | GHSA-8mxq-7xr7-2fxj | jupyterhub-ltiauthenticator | exclude | b | LTI nonce store DoS. |  |  |
| 56 | GHSA-cxj8-ggf2-p57c | signalk-server | exclude | b | redirect_uri built from Host header; relies on IdP acceptance, not a client acceptance check. |  |  |
| 57 | GHSA-mj24-pqx2-6788 | github.com/casdoor/casdoor | exclude | a | IdP (Casdoor) open redirect; no fixed release. |  |  |
| 58 | GHSA-9jpj-g8vv-j5mf | openclaw | exclude | c | Gemini-only flow; PKCE verifier reused as state. |  |  |
| 59 | GHSA-x3f4-v83f-7wp2 | github.com/authorizerdev/authorizer | exclude | a | IdP (Authorizer) redirect_uri validation. |  |  |
| 60 | GHSA-cjw9-ghj4-fwxf | fast-jwt | exclude | b | ReDoS in JWT verifier. |  |  |
| 61 | GHSA-8jvc-mcx6-r4cg | code.vikunja.io/api | exclude | b | TOTP not enforced on OIDC login path; no protocol field. |  |  |
| 62 | GHSA-h9cx-xjg6-5v2w | github.com/fluxcd/notification-controller | exclude | a | Webhook receiver validating Google OIDC tokens (resource server). |  |  |
| 63 | GHSA-fhvp-9hcj-6m33 | github.com/oxia-db/oxia | exclude | a | RPC server validating bearer OIDC tokens (resource server). |  |  |
| 64 | GHSA-jhm7-29pj-4xvf | @node-oauth/oauth2-server | exclude | a | Authorization server PKCE handling. |  |  |
| 65 | GHSA-jj8c-mmj3-mmgv | authlib | include | - | Cache-backed OAuth state not bound to the initiating client/session (login CSRF). | authlib < 1.6.11; fixed 1.6.11 (note: same flaw class as development advisory GHSA-fg6f-75jq-6523, fixed 1.6.6) | Attacker starts a flow, stops before the callback, and sends the callback URL to the victim, tying the attacker's account to the victim. |
| 66 | GHSA-5w6h-pjw6-wvc6 | apache-airflow-providers-keycloak | include | - | Keycloak login flow neither generates nor validates state (no PKCE). | apache-airflow-providers-keycloak 0.0.1-<0.7.0; fixed 0.7.0 | Attacker with an account in the same realm delivers a crafted callback URL, logging the victim into the attacker's Airflow session. |
| 67 | GHSA-25cw-98hg-g3cg | admidio/admidio | exclude | a | SAML IdP (Admidio) signature result ignored. |  |  |
| 68 | GHSA-3gx8-q682-38mx | roadiz/openid | include | - | OIDC nonce sent but never stored or validated (ID Token replay). | roadiz/openid < 2.3.43, 2.5.0-<2.5.45, 2.6.0-<2.6.31, 2.7.0-<2.7.18; fixed 2.3.43, 2.5.45, 2.6.31, 2.7.18 | Attacker replays a captured ID Token, accepted because the nonce is never validated. |
| 69 | GHSA-f6x8-65q6-j9m9 | n8n | exclude | a | n8n MCP OAuth server open redirect. |  |  |
| 70 | GHSA-p9w9-87c8-m235 | admidio/admidio | exclude | a | SAML IdP (Admidio) ACS URL validation. |  |  |
| 71 | GHSA-f6qq-3m3h-4g42 | github.com/go-pkgz/auth, github.com/go-pkgz/auth/v2 | exclude | c | Patreon-provider-only user ID mapping. |  |  |
| 72 | GHSA-rpfr-x88x-xwcw | github.com/pelicanplatform/pelican | exclude | b | Admin privilege mapping after OAuth login. |  |  |
| 73 | GHSA-5w8w-26ch-v5cw | wwbn/avideo | exclude | b | Password hash leaked in redirect URL. |  |  |
| 74 | GHSA-7jrr-xw9c-mj39 | github.com/0xJacky/Nginx-UI | exclude | b | Settings disclosure. |  |  |
| 75 | GHSA-9hmg-827w-9rhj | github.com/nuts-foundation/nuts-node | exclude | a | Token introspection endpoint (authorization server). |  |  |
| 76 | GHSA-qpgq-5g92-j5q8 | openmage/magento-lts | exclude | b | Open redirect unrelated to login. |  |  |
| 77 | GHSA-vvvv-983w-r7pv | @workos/authkit-session | exclude | c | WorkOS AuthKit-only; open redirect from state-derived return path. |  |  |
| 78 | GHSA-84jc-3hj2-hwc7 | kanidmd_lib | exclude | a | IdP (kanidm) image upload. |  |  |
| 79 | GHSA-pjv4-3c63-699f | github.com/open-telemetry/opentelemetry-collector-contrib/extension/azureauthextension | exclude | a | Bearer token validation in collector (resource server); no fixed release. |  |  |
| 80 | GHSA-p64j-f4x9-wq66 | github.com/lin-snow/Ech0 | exclude | b | Validation of the application's own post-login redirect target, not a protocol field. |  |  |
| 81 | GHSA-27ph-8q4f-h7m7 | github.com/free5gc/bsf | exclude | b | free5GC DoS. |  |  |
| 82 | GHSA-3p28-73q7-45xp | github.com/free5gc/nef | exclude | b | free5GC missing API auth. |  |  |
| 83 | GHSA-3x8w-4f7p-xxc2 | open-webui | exclude | b | Cache poisoning. |  |  |
| 84 | GHSA-44qj-cghf-9p97 | github.com/free5gc/smf | exclude | b | free5GC DoS. |  |  |
| 85 | GHSA-4rqf-grm6-vf75 | github.com/free5gc/udr | exclude | b | free5GC DoS. |  |  |
| 86 | GHSA-5f62-53r8-qrqf | github.com/free5gc/nef | exclude | b | free5GC missing API auth. |  |  |
| 87 | GHSA-95c3-6vvw-4mrq | github.com/modelcontextprotocol/registry | exclude | a | Registry accepting GitHub OIDC tokens (CI tokens), not browser login. |  |  |
| 88 | GHSA-f8qv-7x5w-qr48 | github.com/free5gc/nrf | exclude | b | free5GC DoS. |  |  |
| 89 | GHSA-jqfc-gwj5-3w63 | github.com/free5gc/udr | exclude | b | free5GC DoS. |  |  |
| 90 | GHSA-p9mg-74mg-cwwr | github.com/free5gc/smf | exclude | b | free5GC DoS. |  |  |
| 91 | GHSA-rwww-x45w-p52w | github.com/free5gc/nef | exclude | b | free5GC missing API auth. |  |  |
| 92 | GHSA-wqfh-gq79-j8mf | github.com/free5gc/nef | exclude | b | free5GC missing API auth. |  |  |
| 93 | GHSA-wwqh-7jm5-gj7w | github.com/free5gc/pcf | exclude | b | free5GC DoS. |  |  |
| 94 | GHSA-8jr5-6gvj-rfpf | @yoda.digital/gitlab-mcp-server | exclude | b | Unauthenticated SSE transport. |  |  |
| 95 | GHSA-9mqq-jqxf-grvw | PraisonAI | exclude | b | Path traversal. |  |  |
| 96 | GHSA-qqcj-rghw-829x | io.unitycatalog:unitycatalog-server | uncertain | a | Issuer not validated, but in a token-exchange API endpoint that validates externally supplied JWTs rather than a browser login callback. | io.unitycatalog:unitycatalog-server < 0.4.1 (last affected 0.4.0); fixed 0.4.1 | Attacker signs a JWT with their own issuer/JWKS naming any user and exchanges it for a Unity Catalog access token. |
| 97 | GHSA-c73c-x77g-854r | @gitlawb/openclaude | exclude | b | DoS of local callback server via error parameter. |  |  |
| 98 | GHSA-j274-39qw-32c9 | getgrav/grav | exclude | b | Twig sandbox secret leak. |  |  |
| 99 | GHSA-r95x-qfjj-fjj2 | authlib | exclude | a | Authorization server open redirect. |  |  |
| 100 | GHSA-24c9-2m8q-qhmh | open-webui | exclude | b | SSRF via picture claim. |  |  |
| 101 | GHSA-h3ww-q6xx-w7x3 | open-webui | exclude | b | First-user race condition. |  |  |
| 102 | GHSA-wxw3-q3m9-c3jr | better-auth | development | d | Development CVE (better-auth). |  |  |
| 103 | GHSA-4x37-hw65-52w8 | org.keycloak:keycloak-services | exclude | a | Keycloak IdP introspection. |  |  |
| 104 | GHSA-hf67-5vvq-fm3r | org.keycloak:keycloak-services | exclude | a | Keycloak IdP session fixation. |  |  |
| 105 | GHSA-34r5-q4jw-r36m | samlify | exclude | a | XML injection in IdP-side assertion templating. |  |  |
| 106 | GHSA-97r5-pg8x-p63p | Flask-Security-Too | exclude | b | Reauthentication accepts another user's genuine OAuth identity; app-level check. |  |  |
| 107 | GHSA-99gv-2m7h-3hh9 | github.com/nezhahq/nezha | exclude | b | Authorization bypass. |  |  |
| 108 | GHSA-29fc-p6c4-24cg | symfony/security-http, symfony/symfony | exclude | a | Bearer access-token handler (resource server). |  |  |
| 109 | GHSA-xg76-5qj2-2hhv | admidio/admidio | exclude | b | Admin CSRF. |  |  |
| 110 | GHSA-4x3x-869w-xx3m | shopware/core, shopware/platform | exclude | b | Open redirect via Referer fallback. |  |  |
| 111 | GHSA-5x9f-6vg5-qg4m | github.com/siderolabs/omni | exclude | b | Race on the application's own single-use session token. |  |  |
| 112 | GHSA-273q-qgh5-wrj6 | github.com/juev/nebula-mesh | exclude | b | Missing CSRF tokens. |  |  |
| 113 | GHSA-w8p2-r796-3vmq | authlib | exclude | a | Authorization server open redirect. |  |  |
| 114 | GHSA-4r8w-73jc-3m7q | org.springframework.security:spring-security-oauth2-authorization-server | exclude | a | Authorization server request_uri validation. |  |  |
| 115 | GHSA-g759-4pxw-6692 | @hulumi/policies | exclude | b | IAM policy linter. |  |  |
| 116 | GHSA-rqfj-vv8r-xhqc | github.com/juev/nebula-mesh | exclude | b | Cookies lack Secure attribute. |  |  |
| 117 | GHSA-9mrv-8pvf-hf4m | org.apache.cxf:cxf-rt-rs-security-oauth2 | exclude | a | Access-token validator (resource server). |  |  |
| 118 | GHSA-9wcp-79g5-5c3c | com.appsmith:server | exclude | b | Race condition. |  |  |
| 119 | GHSA-wxq7-x3qp-vcr8 | @budibase/backend-core | exclude | b | CSRF middleware bypass. |  |  |
| 120 | GHSA-993g-76c3-p5m4 | PyJWT | exclude | b | JWKS URL scheme SSRF. |  |  |
| 121 | GHSA-jq35-7prp-9v3f | pyjwt | exclude | b | JWT library algorithm allow-list; not an RP login check. |  |  |
| 122 | GHSA-226f-f24g-524w | open-webui | exclude | b | SSRF via picture claim. |  |  |
| 123 | GHSA-664h-gpgq-h6xx | n8n | exclude | b | Wrong scope on endpoints. |  |  |
| 124 | GHSA-4qq2-2j2x-x62c | praisonai | exclude | a | MCP server auth policy. |  |  |
| 125 | GHSA-wcpr-6g7x-p44r | github.com/googleapis/mcp-toolbox | exclude | a | Opaque token introspection (resource server). |  |  |
| 126 | GHSA-48pq-2xq3-c2m4 | CoreWCF.Primitives | exclude | a | WCF service SAML token (WS-Security), not browser login. |  |  |
| 127 | GHSA-hcxc-wf8j-23hv | github.com/openfga/openfga | exclude | a | Bearer token audience (resource server). |  |  |
| 128 | GHSA-jr33-mw75-7j8f | dbt-mcp | exclude | b | Unauthenticated endpoint leaks tokens. |  |  |
| 129 | GHSA-35c4-rvc8-frhm | @budibase/server | exclude | b | Unauthenticated endpoint. |  |  |
| 130 | GHSA-cq9c-6w48-qmfg | @actual-app/sync-server | exclude | b | Session not revoked after disabling user. |  |  |
| 131 | GHSA-fq9h-c788-fx73 | org.openidentityplatform.openam:openam-oauth2 | exclude | a | IdP (OpenAM) XSS. |  |  |
| 132 | GHSA-5c25-7vpj-9mqh | github.com/nezhahq/nezha | exclude | b | Path traversal. |  |  |
| 133 | GHSA-9rc6-8cjv-rcvx | github.com/nezhahq/nezha | exclude | b | redirect_uri built from Host header; relies on IdP acceptance. |  |  |
| 134 | GHSA-f5mr-q85p-6hh6 | github.com/sigstore/fulcio | exclude | a | Fulcio (issuer) discovery SSRF. |  |  |
| 135 | GHSA-6929-8p9f-26jx | simplesamlphp/saml2, simplesamlphp/saml2-legacy | include | - | SP treats an unsigned embedded Response as valid for the wrong IdP in HTTP-Artifact binding. | simplesamlphp/saml2 < 4.19.3, 4.20.0-<4.20.2, 5.0.0-<5.0.6, 6.0.0-<6.2.1 (and saml2-legacy < 4.19.3, 4.20.0-<4.20.2); fixed 4.19.3, 4.20.2, 5.0.6, 6.2.1 | In a multi-IdP SP using HTTP-Artifact, an attacker IdP delivers an unsigned embedded Response naming another IdP as issuer, accepted via TLS-validator confusion. |
| 136 | GHSA-84hp-mqvj-3p8h | mcp-memory-service | exclude | b | Missing authentication on API. |  |  |
| 137 | GHSA-q8r6-xj3f-wrrm | simplesamlphp/simplesamlphp | include | - | SP accepts a Response from an IdP other than the one expected, via unsigned Response InResponseTo. | simplesamlphp/simplesamlphp < 2.4.7, 2.5.0-<2.5.2; fixed 2.4.7, 2.5.2 | In a multi-IdP SP, a response from IdP B with unsigned Response InResponseTo is bound to an SP state created for IdP A. |
| 138 | GHSA-26v7-h57m-gh9m | github.com/QuantumNous/new-api | exclude | b | CSRF on email/WeChat bind endpoints. |  |  |
| 139 | GHSA-392p-2q2v-4372 | @better-auth/oauth-provider, better-auth | exclude | a | Authorization server refresh-token rotation. |  |  |
| 140 | GHSA-86j7-9j95-vpqj | better-auth | exclude | a | Authorization server (oidc-provider plugin) XSS. |  |  |
| 141 | GHSA-f66q-9rf6-8795 | Flask-Security-Too | exclude | b | WebAuthn reauthentication. |  |  |
| 142 | GHSA-fmh4-wcc4-5jm3 | better-auth | exclude | b | Invitation acceptance. |  |  |
| 143 | GHSA-p2fr-6hmx-4528 | @better-auth/oauth-provider | exclude | a | Authorization server resource indicators. |  |  |
| 144 | GHSA-6h3c-r723-7fx3 | nl.nl-portal:taak | exclude | b | IDOR. |  |  |
| 145 | GHSA-h29v-hj44-q8cv | github.com/authorizerdev/authorizer | exclude | a | IdP (Authorizer) redirect_uri validation. |  |  |
| 146 | GHSA-m3cx-mwpg-32jg | github.com/forgekeep/nebula-mesh | exclude | b | State map DoS. |  |  |
| 147 | GHSA-pr64-jmmf-jp54 | github.com/stacklok/toolhive | exclude | b | SSRF. |  |  |
| 148 | GHSA-jpw9-pfvf-9f58 | mcp | exclude | b | Session principal binding in MCP server. |  |  |
| 149 | GHSA-45gf-fjxp-cjpq | meta-ads-mcp | exclude | b | SSRF. |  |  |
| 150 | GHSA-xj6q-8x83-jv6g | axios | exclude | b | Prototype pollution. |  |  |
| 151 | GHSA-2fcr-jfvc-vgg2 | code.gitea.io/gitea | exclude | b | SSRF. |  |  |
| 152 | GHSA-g9g6-qhrc-p3qc | code.gitea.io/gitea | exclude | b | Disabled account re-enabled on OAuth login; account status, not a field check. |  |  |
| 153 | GHSA-vrhc-jjfc-m3m3 | code.gitea.io/gitea | exclude | b | Deactivated account reactivated on OAuth login; account status. |  |  |
| 154 | GHSA-vxv2-8j6r-pcpg | code.gitea.io/gitea | exclude | a | Gitea as authorization server (introspection). |  |  |
| 155 | GHSA-7p3p-8qv8-m2vh | org.eclipse.jetty:jetty-server | exclude | b | HTTP Host/authority mismatch. |  |  |
| 156 | GHSA-x445-f3h2-j279 | @auth/core, next-auth | include | - | state, nonce and PKCE check cookies are not bound to the provider that created them (cross-provider mix-up). | @auth/core < 0.41.3; next-auth < 4.24.15 and 5.0.0-beta.1-<5.0.0-beta.32; fixed 0.41.3, 4.24.15, 5.0.0-beta.32 | In a multi-provider app with linking, attacker makes the check cookie minted for one provider satisfy the callback of another, linking the attacker's account to the victim. |
| 157 | GHSA-38hq-7x33-php4 | @backstage/plugin-auth-backend | exclude | a | Backstage acting as authorization server (dynamic client registration). |  |  |
| 158 | GHSA-855v-hq7w-jmjw | open-webui | exclude | b | Revoked JWT accepted on realtime endpoints. |  |  |
| 159 | GHSA-cmwh-g2h8-c222 | poweradmin/poweradmin | exclude | b | Account mapping by sub under case/accent-insensitive collation; the message itself is genuine. |  |  |
| 160 | GHSA-hp6v-6jw7-gv2f | @budibase/server | exclude | c | email_verified not checked, but no fixed release in affected ranges (last_affected only). |  |  |
| 161 | GHSA-hr66-5mqr-8mpx | @budibase/server | exclude | b | Information disclosure. |  |  |
| 162 | GHSA-rjg6-39jm-rgg4 | @better-auth/scim | exclude | b | SCIM provider-id collision. |  |  |
| 163 | GHSA-v6w6-358x-2433 | github.com/cloudreve/Cloudreve/v4, github.com/cloudreve/Cloudreve/v3 | exclude | b | OAuth scope enforcement on admin API. |  |  |
| 164 | GHSA-vqxv-6xrh-49cp | org.openidentityplatform.openam:openam-oauth2 | exclude | a | IdP (OpenAM) XSS. |  |  |
| 165 | GHSA-3735-5339-xfwx | poweradmin/poweradmin | exclude | b | redirect_uri / ACS URL built from Host header; relies on IdP acceptance. |  |  |
| 166 | GHSA-hp74-gm6m-2qm5 | github.com/pocket-id/pocket-id/backend | exclude | a | IdP (Pocket ID) reauthentication. |  |  |
| 167 | GHSA-pp92-crg2-gfv9 | oauth2 | exclude | b | Bearer token leaked on redirect by HTTP client. |  |  |
| 168 | GHSA-prq8-7wvh-44qh | oauth | exclude | b | OAuth 1.0 token-request redirect handling. |  |  |
| 169 | GHSA-w6p7-2fxx-4f44 | github.com/pocket-id/pocket-id/backend | exclude | a | IdP (Pocket ID) refresh token flow. |  |  |
| 170 | GHSA-8hm4-r66f-29wr | alextselegidis/easyappointments | exclude | c | Google Calendar OAuth binding, not login. |  |  |
| 171 | GHSA-xpxj-f2fm-rqch | github.com/OliveTin/OliveTin | exclude | b | State map DoS. |  |  |
| 172 | GHSA-rq84-p6rr-vf89 | open-webui | uncertain | a | Accepts provider access tokens issued to any client, but in a token-exchange API (validated via userinfo), not the browser login callback. | open-webui 0.8.0-<0.11.0; fixed 0.11.0 | Attacker holding an access token minted for any client of the same provider exchanges it for an Open WebUI session as that user. |
| 173 | GHSA-wch5-xp77-fxg4 | flowise | exclude | a | OAuth2 credential storage for integrations, not login. |  |  |
| 174 | GHSA-fpmh-vx4h-xc33 | org.openidentityplatform.openam:openam-core | exclude | a | IdP (OpenAM) cookie setting. |  |  |
| 175 | GHSA-8g4w-4ffg-8vgx | 9router | exclude | b | SSRF; no fixed release. |  |  |
| 176 | GHSA-m44r-7c5h-m6mj | @medplum/core | uncertain | a | Prefix redirect-URI match and trusted raw state in the external-IdP callback, but the redirect URI checked is that of Medplum's own OAuth clients (authorization-server role). | @medplum/core < 5.1.6 (last affected 5.1.5); fixed 5.1.6 | Attacker tampers with state.redirectUri so that, after the external IdP login, Medplum sends the login code to an attacker URL sharing a registered prefix. |
| 177 | GHSA-m5w8-4gq2-6f8x | vm2 | exclude | b | Sandbox escape. |  |  |
| 178 | GHSA-qqff-5854-px68 | github.com/vouch/vouch-proxy | exclude | b | Cookie DoS. |  |  |
| 179 | GHSA-ppx3-28rw-8fpf | utcp-gql, utcp-websocket | exclude | b | SSRF. |  |  |
| 180 | GHSA-6hx8-3wjj-gr8g | webob | exclude | b | Open redirect in WebOb. |  |  |
| 181 | GHSA-2wvm-8mvp-22qv | github.com/pocket-id/pocket-id/backend | exclude | a | IdP (Pocket ID) open redirect. |  |  |
| 182 | GHSA-334q-h5g3-fpxv | github.com/free5gc/ausf | exclude | b | free5GC AUSF race. |  |  |
| 183 | GHSA-rxpg-wjf8-qv9c | org.yamcs:yamcs-core | exclude | a | XSS on Yamcs authorize endpoint. |  |  |
| 184 | GHSA-fm3f-ch8h-qw8q | @hono/oauth-providers | exclude | c | State fails open, but only in provider-specific backends (Google, GitHub, Facebook, Discord, Twitch, LinkedIn, MS Entra); no generic OIDC provider. |  |  |
| 185 | GHSA-3g9q-v48f-hh9w | open-webui | exclude | b | Back-channel logout DoS. |  |  |
| 186 | GHSA-hf57-cqmx-p4gr | omniroute | exclude | b | RCE. |  |  |
| 187 | GHSA-rqx4-3f6q-3x2v | @mockoon/commons-server, @mockoon/cli | exclude | b | Unauthenticated admin API. |  |  |
| 188 | GHSA-vrh8-c9cm-wh8v | github.com/zitadel/zitadel | exclude | a | IdP (ZITADEL) token exchange. |  |  |
| 189 | GHSA-rf68-8gjr-36q7 | github.com/nezhahq/nezha | exclude | b | redirect_uri from Host header; no affected ranges. |  |  |
| 190 | GHSA-jgh3-fggc-mcpm | github.com/obot-platform/obot | exclude | b | SSRF. |  |  |
| 191 | GHSA-xwmw-prc4-v3cr | github.com/obot-platform/obot | exclude | a | Obot as authorization server (DCR). |  |  |
| 192 | GHSA-phg3-3g28-wq9v | github.com/hatchet-dev/hatchet | exclude | c | Empty-state login CSRF only for Google, GitHub and Slack integrations. |  |  |
| 193 | GHSA-328g-jx67-v94g | github.com/tinyauthapp/tinyauth | exclude | b | Forward-auth ACL case sensitivity. |  |  |
| 194 | GHSA-8fcf-v89g-xpg6 | github.com/traefik/traefik/v3, github.com/traefik/traefik | exclude | b | Timing oracle. |  |  |
| 195 | GHSA-g2r2-3j32-j27x | mcp-atlassian | exclude | b | XSS in local callback. |  |  |
| 196 | GHSA-g5xv-mhgm-v5f6 | mcp-atlassian | exclude | b | Token file permissions. |  |  |
| 197 | GHSA-w89x-c962-c44g | github.com/cloudreve/Cloudreve/v4 | exclude | b | OAuth scope enforcement. |  |  |
| 198 | GHSA-wrhw-j3f9-8vc6 | mcp-atlassian | exclude | a | MCP server token verifier. |  |  |
| 199 | GHSA-6mwv-4mrm-5p3m | 9router | exclude | b | SSRF. |  |  |
| 200 | GHSA-x7qq-23vw-7pfg | social-auth-core | exclude | c | LoginRadius-backend only. |  |  |
| 201 | GHSA-3cc2-h3v6-rqpq | github.com/siyuan-note/siyuan/kernel | exclude | b | WebSocket origin check. |  |  |
| 202 | GHSA-jxw3-mjmx-3pqm | langflow | exclude | b | Weak key derivation. |  |  |
| 203 | GHSA-6qxp-vccf-f47h | @modelcontextprotocol/sdk, @modelcontextprotocol/client | exclude | a | MCP SDK OAuth client sends credentials to server-chosen AS; not a browser login of an application. |  |  |
| 204 | GHSA-5hjw-83fp-phq9 | fast-jwt | exclude | a | Generic JWT library claim validation; not an RP login component. |  |  |
| 205 | GHSA-v3p6-34mc-hj7v | code.vikunja.io/api | exclude | b | Scoped API token escalation. |  |  |
| 206 | GHSA-xv7q-fvmc-jx96 | code.vikunja.io/api | include | - | OIDC email-fallback links to a local account without checking email_verified. | code.vikunja.io/api 1.0.0-<2.4.0 (last affected 2.3.0); fixed 2.4.0 | With emailfallback on, attacker makes the issuer emit a token with the victim's (unverified) email and logs in as the victim's local account. |
| 207 | GHSA-44xr-mrhh-qm78 | github.com/0xJacky/Nginx-UI | exclude | c | Constant state in the Casdoor-only SSO flow. |  |  |
| 208 | GHSA-526j-582w-7fm9 | social-auth-core | exclude | c | LINE-backend only. |  |  |
| 209 | GHSA-953h-535j-jg2v | github.com/envoyproxy/ai-gateway | exclude | b | MCP session resume subject check. |  |  |
| 210 | GHSA-vqqp-x5qm-5qp4 | fastmcp, fastmcp-slim | exclude | a | M2M client credentials issuer binding (MCP client), not browser login. |  |  |
| 211 | GHSA-965c-763c-88jm | better-auth | exclude | b | OAuth state value usable as a magic-link token; not a protocol field check. |  |  |
| 212 | GHSA-c5mf-xmp2-59rc | authlib | include | - | RP skips nonce validation when the ID Token carries nonce_supported=false. | authlib < 1.9.0 (last affected 1.8.0); fixed 1.9.0 | Attacker replays a captured victim ID Token carrying nonce_supported=false into their own session, skipping the nonce check. |
| 213 | GHSA-fch4-3c6x-j4gc | authlib | exclude | a | Authorization server JWT bearer grant. |  |  |
| 214 | GHSA-jj7h-c3hg-m23x | authlib | exclude | b | is_secure_transport prefix check; no login acceptance. |  |  |
| 215 | GHSA-q686-2qmg-hqc7 | authlib | exclude | a | Authorization server implicit grant. |  |  |
| 216 | GHSA-r4xp-prcw-77qf | better-auth | exclude | b | OAuth Proxy plugin trusts any decryptable profile; flaw in the proxy's own encrypted state, not in a check of an IdP message. |  |  |
| 217 | GHSA-x4rv-c3wx-4cr8 | authlib | exclude | a | Authorization server JAR SSRF. |  |  |
| 218 | GHSA-h2r5-x5m7-3935 | social-auth-core | development | d | Development CVE (python-social-auth). |  |  |
| 219 | GHSA-7984-qgvg-3j9c | oauthlib | exclude | a | Authorization server token grants. |  |  |
| 220 | GHSA-f42p-wjw5-97qh | zizmor | exclude | b | Credentials in debug log. |  |  |
| 221 | GHSA-q4xm-p75h-h9p3 | github.com/pocket-id/pocket-id/backend | exclude | a | IdP (Pocket ID) client credentials grant. |  |  |
| 222 | GHSA-rm8c-2cv8-jwf6 | github.com/pocket-id/pocket-id/backend | exclude | a | IdP (Pocket ID) email verification. |  |  |
| 223 | GHSA-62m9-f875-rqw6 | gpustack | include | - | SAML callback never verifies the SAMLResponse (signature, issuer, audience, destination). | gpustack 0.7.1-<2.2.2; fixed 2.2.2 | Attacker posts an unsigned forged SAMLResponse naming any user to the callback and gets a session. |
| 224 | GHSA-w553-pwx6-3mg9 | litesaml/lightsaml | include | - | Signature wrapping: SP reads claims from an assertion other than the one the signature covers. | litesaml/lightsaml 4.0.0-<4.7.1, 5.0.0-<5.0.1; fixed 4.7.1, 5.0.1 | Attacker wraps one captured genuine signed assertion with an attacker-authored assertion whose claims the SP reads. |
| 225 | GHSA-r7hw-jx6r-756g | simplesamlphp/saml2 | include | - | SP returns an unsigned embedded Response in HTTP-Artifact binding without verification (incomplete fix). | simplesamlphp/saml2 6.2.2-<6.2.4, 7.0.0-rc1-<7.0.0-rc2; fixed 6.2.4, 7.0.0-rc2 | Attacker controlling one federation IdP sends an unsigned embedded Response via HTTP-Artifact that the SP accepts unverified. |
| 226 | GHSA-5hj8-q7fv-qrj6 | github.com/russellhaering/gosaml2 | exclude | b | Panic (DoS) on short CipherValue. |  |  |
| 227 | GHSA-8fh7-7q4q-cq52 | miren.dev/runtime | exclude | b | TLS client certificate verification. |  |  |
| 228 | GHSA-qx49-fqc8-xw99 | mcp | exclude | a | MCP SDK OAuth client credential binding; not browser login of an application. |  |  |
| 229 | GHSA-7vw6-2xxx-fch6 | istio.io/istio | exclude | b | JWKS fetch DoS. |  |  |
| 230 | GHSA-68x5-h4fj-7x4j | sylius/paypal-plugin | exclude | b | Webhook token leak / SSRF. |  |  |
| 231 | GHSA-qchf-7rv9-8wmm | @wbce-d9/api | exclude | b | Query params override the outgoing redirect_uri/state/nonce; state and nonce are still checked on callback, redirect_uri depends on IdP. |  |  |
