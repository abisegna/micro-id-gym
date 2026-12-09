# Candidates of the unseen test set

Listed by `evaluation/list_candidates.py` from github/advisory-database at commit `b78e2bec8d9814fccac2b6ea30ccf52725a7146f`, before any advisory was read in full. 231 advisories, by publication date.

| # | Published | GHSA | CVE | Ecosystem | Packages | Summary | Note |
|---|---|---|---|---|---|---|---|
| 1 | 2025-01-06 | GHSA-237r-r8m4-4q88 | CVE-2025-21617 | Packagist | guzzlehttp/oauth-subscriber | Guzzle OAuth Subscriber has insufficient nonce entropy |  |
| 2 | 2025-01-17 | GHSA-v4mq-x674-ff73 | CVE-2025-23206 | npm | aws-cdk-lib | AWS Cloud Development Kit (AWS CDK) IAM OIDC custom resource allows connection to unauthorized OIDC provider |  |
| 3 | 2025-01-22 | GHSA-qjw6-xvrm-5f2h | CVE-2025-24398 | Maven | io.jenkins.plugins:atlassian-bitbucket-server-integration | Bitbucket Server Integration Plugin allows bypassing CSRF protection for any URL |  |
| 4 | 2025-02-18 | GHSA-36h8-r92j-w9vw | CVE-2025-24894 | NuGet | SPID.AspNetCore.Authentication | The AspNetCore Remote Authenticator for SPID Allows SAML Response Signature Verification Bypass |  |
| 5 | 2025-02-18 | GHSA-vq63-8f72-f486 | CVE-2025-24895 | NuGet | CIE.AspNetCore.Authentication | AspNetCore Remote Authenticator for CIE3.0 Allows SAML Response Signature Verification Bypass |  |
| 6 | 2025-02-28 | GHSA-pwhh-q4h6-w599 | CVE-2025-27154 | PyPI | spotipy | Spotipy's cache file, containing spotify auth token, is created with overly broad permissions |  |
| 7 | 2025-04-01 | GHSA-6chf-hhqf-749c | CVE-2025-31684 | Packagist | drupal/oauth2_client | Drupal OAuth2 Client Cross-Site Request Forgery (CSRF) |  |
| 8 | 2025-05-01 | GHSA-4pc9-x2fx-p7vj | CVE-2025-4143 | npm | @cloudflare/workers-oauth-provider | @cloudflare/workers-oauth-provider missing validation of redirect_uri on authorize endpoint |  |
| 9 | 2025-05-22 | GHSA-c37v-3c8w-crq8 | CVE-2025-48374 | Go | zotregistry.dev/zot | zot logs secrets |  |
| 10 | 2025-07-22 | GHSA-9g4j-v8w5-7x42 | CVE-2025-53942 | Go | goauthentik.io | Authentik has insufficient check for account active status when authenticating with OAuth/SAML Sources |  |
| 11 | 2025-09-24 | GHSA-xph5-278p-26qx | CVE-2025-59426 | npm | @lobehub/chat | lobe-chat has an Open Redirect |  |
| 12 | 2025-10-02 | GHSA-p8hw-rfjg-689h | CVE-2025-54286 | Go | github.com/canonical/lxd | Canonical LXD CSRF Vulnerability When Using Client Certificate Authentication with the LXD-UI |  |
| 13 | 2025-10-16 | GHSA-6q7m-p8cc-998r | CVE-2025-58073 | Go | github.com/mattermost/mattermost-server, github.com/mattermo | Mattermost has a Missing Authorization vulnerability |  |
| 14 | 2025-10-22 | GHSA-ghfh-fmx4-26h8 | CVE-2025-62513 | Go | github.com/openbao/openbao | OpenBao leaks HTTPRawBody in Audit Logs |  |
| 15 | 2025-10-22 | GHSA-m732-5p4w-x69g | CVE-2025-62610 | npm | hono | Hono Improper Authorization vulnerability |  |
| 16 | 2025-10-29 | GHSA-c2jp-c369-7pvx | - | PyPI | fastmcp | FastMCP Auth Integration Allows for Confused Deputy Account Takeover |  |
| 17 | 2025-11-06 | GHSA-38jw-g2qx-4286 | CVE-2025-64432 | Go | kubevirt.io/kubevirt | KubeVirt Affected by an Authentication Bypass in Kubernetes Aggregation Layer  |  |
| 18 | 2025-11-27 | GHSA-3x39-62h4-f8j6 | CVE-2025-12419 | Go | github.com/mattermost/mattermost-server, github.com/mattermo | Mattermost fails to properly validate OAuth state tokens during OpenID Connect authentication |  |
| 19 | 2025-12-01 | GHSA-r77h-rpp9-w2xm | CVE-2025-66040 | PyPI | spotipy | Spotipy has a XSS vulnerability in its OAuth callback server |  |
| 20 | 2025-12-19 | GHSA-5j53-63w8-8625 | CVE-2025-68481 | PyPI | fastapi-users | FastAPI Users Vulnerable to 1-click Account Takeover in Apps Using FastAPI SSO |  |
| 21 | 2025-12-19 | GHSA-hp6r-r9vc-q8wx | CVE-2025-14546 | PyPI | fastapi-sso | FastAPI SSP is vulnerable to Cross-site Request Forgery (CSRF) through improper OAuth parameter validation | development |
| 22 | 2026-01-08 | GHSA-fg6f-75jq-6523 | CVE-2025-68158 | PyPI | authlib | Authlib has 1-click Account Takeover vulnerability | development |
| 23 | 2026-01-13 | GHSA-59jp-pj84-45mr | CVE-2026-22772 | Go | github.com/sigstore/fulcio | Fulcio is vulnerable to Server-Side Request Forgery (SSRF) via MetaIssuer Regex Bypass |  |
| 24 | 2026-01-13 | GHSA-whqx-f9j3-ch6m | CVE-2026-22703 | Go | github.com/sigstore/cosign/v2, github.com/sigstore/cosign/v3 | Cosign verification accepts any valid Rekor entry under certain conditions |  |
| 25 | 2026-01-22 | GHSA-j8hf-cp34-g4j7 | CVE-2026-24124 | Go | d7y.io/dragonfly/v2 | Dragonfly Manager Job API Unauthenticated Access |  |
| 26 | 2026-01-26 | GHSA-hm8f-75xx-w2vr | CVE-2026-24408 | PyPI | sigstore | sigstore CSRF possibility in OIDC authentication during signing |  |
| 27 | 2026-02-02 | GHSA-6whj-7qmg-86qj | CVE-2025-69207 | PyPI | khoj | Khoj has an IDOR in Notion OAuth Flow that Enables Index Poisoning |  |
| 28 | 2026-02-18 | GHSA-7rcp-mxpq-72pj | CVE-2026-28477 | npm | openclaw | OpenClaw Chutes manual OAuth state validation bypass can cause credential substitution |  |
| 29 | 2026-02-27 | GHSA-qmjj-p7m9-wjrv | CVE-2026-27638 | npm | @actual-app/sync-server | @actual-app/sync-server: Missing authorization in sync endpoints allows cross-user budget file access in multi |  |
| 30 | 2026-03-02 | GHSA-45m3-398w-m2m9 | CVE-2026-28789 | Go | github.com/OliveTin/OliveTin | OliveTin has unauthenticated DoS via concurrent map writes in OAuth2 state handling |  |
| 31 | 2026-03-02 | GHSA-fcrh-fqxh-6fx6 | CVE-2026-28508 | Packagist | idno/known | Idno Vulnerable to Unauthenticated SSRF via URL Unfurl Endpoint |  |
| 32 | 2026-03-03 | GHSA-6g25-pc82-vfwp | - | npm | openclaw | OpenClaw: macOS beta onboarding exposed PKCE verifier via OAuth state |  |
| 33 | 2026-03-04 | GHSA-pr34-2v5x-6qjq | CVE-2026-29191 | Go | github.com/zitadel/zitadel, github.com/zitadel/zitadel/v2 | ZITADEL has 1-Click Account Takeover via XSS in /saml-post Endpoint |  |
| 34 | 2026-03-09 | GHSA-9h33-g3ww-mqff | CVE-2026-28512 | Go | github.com/pocket-id/pocket-id/backend | Pocket ID: OAuth redirect_uri validation bypass via userinfo/host confusion |  |
| 35 | 2026-03-09 | GHSA-qh6q-598w-w6m2 | CVE-2026-28513 | Go | github.com/pocket-id/pocket-id/backend | Pocket ID: OIDC authorization code validation uses AND instead of OR, allowing cross-client token exchange |  |
| 36 | 2026-03-10 | GHSA-wg9x-qfgw-pxhj | CVE-2026-29792 | npm | @feathersjs/authentication-oauth | Feathers has an OAuth Callback Account Takeover issue |  |
| 37 | 2026-03-12 | GHSA-2cjm-2gwv-m892 | CVE-2026-32242 | npm | parse-server | Parse Server's OAuth2 adapter shares mutable state across providers via singleton instance |  |
| 38 | 2026-03-12 | GHSA-3q28-qjrv-qr39 | CVE-2026-32246 | Go | github.com/steveiliop56/tinyauth | Tinyauth vulnerable to TOTP/2FA bypass via OIDC authorize endpoint |  |
| 39 | 2026-03-12 | GHSA-pf93-j98v-25pv | CVE-2026-32112 | PyPI | ha-mcp | ha-mcp has XSS via Unescaped HTML in OAuth Consent Form |  |
| 40 | 2026-03-12 | GHSA-xg2q-62g2-cvcm | CVE-2026-32245 | Go | github.com/steveiliop56/tinyauth | Tinyauth's OIDC authorization codes are not bound to client on token exchange |  |
| 41 | 2026-03-13 | GHSA-4v26-v6cg-g6f9 | CVE-2026-32313 | Packagist | robrichards/xmlseclibs | xmlseclibs: Missing AES-GCM Authentication Tag Validation on Encrypted Nodes Allows for Unauthorized Decryptio |  |
| 42 | 2026-03-13 | GHSA-r353-4845-pr5p | CVE-2026-32600 | Packagist | simplesamlphp/xml-security | simplesamlphp/xml-security: Missing AES-GCM Authentication Tag Validation on Encrypted Nodes Allows for Unauth |  |
| 43 | 2026-03-16 | GHSA-5h2m-4q8j-pqpj | CVE-2025-69196 | PyPI | fastmcp | FastMCP OAuth Proxy token reuse across MCP servers |  |
| 44 | 2026-03-16 | GHSA-m344-f55w-2m6j | CVE-2026-28498 | PyPI | authlib | Authlib: Fail-Open Cryptographic Verification in OIDC Hash Binding |  |
| 45 | 2026-03-18 | GHSA-hwqm-qvj9-4jr2 | - | Go | github.com/russellhaering/gosaml2 | gosaml2 CBC Padding Panic — Unauthenticated Process Crash |  |
| 46 | 2026-03-18 | GHSA-pcgw-qcv5-h8ch | - | Go | github.com/russellhaering/gosaml2 | Unsigned SAML LogoutRequest Acceptance in gosaml2 |  |
| 47 | 2026-03-24 | GHSA-69fq-xp46-6x23 | CVE-2026-33634 | Go | github.com/aquasecurity/trivy | Trivy ecosystem supply chain was briefly compromised |  |
| 48 | 2026-03-25 | GHSA-vpgc-2f6g-7w7x | CVE-2026-33720 | npm | n8n | n8n Has Authorization Bypass in OAuth Callback via N8N_SKIP_AUTH_ON_OAUTH_CALLBACK |  |
| 49 | 2026-03-26 | GHSA-7q7g-x6vg-xpc3 | CVE-2026-33757 | Go | github.com/openbao/openbao | OpenBao lacks user confirmation for OIDC direct callback mode |  |
| 50 | 2026-03-27 | GHSA-rf88-776r-rcq9 | CVE-2026-33942 | Packagist | saloonphp/saloon | Saloon has insecure deserialization in AccessTokenAuthenticator |  |
| 51 | 2026-03-31 | GHSA-4wwr-7h7c-chqr | CVE-2026-34394 | Packagist | wwbn/avideo | AVideo's CSRF on Admin Plugin Configuration Enables Payment Credential Hijacking |  |
| 52 | 2026-03-31 | GHSA-rww4-4w9c-7733 | CVE-2026-27124 | PyPI | fastmcp | FastMCP: Missing Consent Verification in OAuth Proxy Callback Facilitates Confused Deputy Vulnerabilities |  |
| 53 | 2026-04-01 | GHSA-9q5m-jfc4-wc92 | CVE-2026-33544 | Go | github.com/steveiliop56/tinyauth | Tinyauth has OAuth account confusion via shared mutable state on singleton service instances |  |
| 54 | 2026-04-01 | GHSA-whv5-4q2f-q68g | CVE-2026-29782 | Packagist | devcode-it/openstamanager | OpenSTAManager Affected by Remote Code Execution via Insecure Deserialization in OAuth2 |  |
| 55 | 2026-04-03 | GHSA-8mxq-7xr7-2fxj | CVE-2026-34052 | PyPI | jupyterhub-ltiauthenticator | LTI JupyterHub Authenticator: Unbounded Memory Growth via Nonce Storage (Denial of Service) |  |
| 56 | 2026-04-03 | GHSA-cxj8-ggf2-p57c | CVE-2026-34083 | npm | signalk-server | Signal K Server: OAuth Authorization Code Theft via Unvalidated Host Header in OIDC Flow |  |
| 57 | 2026-04-03 | GHSA-mj24-pqx2-6788 | CVE-2026-5467 | Go | github.com/casdoor/casdoor | Casdoor vulnerable to Open Redirect |  |
| 58 | 2026-04-04 | GHSA-9jpj-g8vv-j5mf | CVE-2026-34511 | npm | openclaw | OpenClaw: Gemini OAuth exposed the PKCE verifier through the OAuth state parameter |  |
| 59 | 2026-04-06 | GHSA-x3f4-v83f-7wp2 | CVE-2026-146404 | Go | github.com/authorizerdev/authorizer | Authorizer: Password reset token theft and full auth token redirect via unvalidated redirect_uri |  |
| 60 | 2026-04-09 | GHSA-cjw9-ghj4-fwxf | CVE-2026-35041 | npm | fast-jwt | fast-jwt has a ReDoS when using RegExp in allowed* leading to CPU exhaustion during token verification |  |
| 61 | 2026-04-10 | GHSA-8jvc-mcx6-r4cg | CVE-2026-34727 | Go | code.vikunja.io/api | Vikunja has TOTP Two-Factor Authentication Bypass via OIDC Login Path |  |
| 62 | 2026-04-10 | GHSA-h9cx-xjg6-5v2w | CVE-2026-40109 | Go | github.com/fluxcd/notification-controller | Flux notification-controller GCR Receiver missing email validation allows unauthorized reconciliation triggeri |  |
| 63 | 2026-04-14 | GHSA-fhvp-9hcj-6m33 | CVE-2026-40946 | Go | github.com/oxia-db/oxia | Oxia has an OIDC token audience validation bypass via SkipClientIDCheck |  |
| 64 | 2026-04-16 | GHSA-jhm7-29pj-4xvf | CVE-2026-41213 | npm | @node-oauth/oauth2-server | @node-oauth/oauth2-server: PKCE code_verifier ABNF not enforced in token exchange allows brute-force redemptio |  |
| 65 | 2026-04-16 | GHSA-jj8c-mmj3-mmgv | CVE-2026-41425 | PyPI | authlib | Authlib: Cross-site request forging when using cache |  |
| 66 | 2026-04-18 | GHSA-5w6h-pjw6-wvc6 | CVE-2026-40948 | PyPI | apache-airflow-providers-keycloak | apache-airflow-providers-keycloak: Missing OAuth 2.0 State and PKCE Enables Login CSRF and Session Fixation |  |
| 67 | 2026-04-29 | GHSA-25cw-98hg-g3cg | CVE-2026-41669 | Packagist | admidio/admidio | Admidio Ignores SAML Signature Validation Result, Processes Forged AuthnRequests and LogoutRequests |  |
| 68 | 2026-04-29 | GHSA-3gx8-q682-38mx | CVE-2026-42206 | Packagist | roadiz/openid | OpenID Connect nonce generated but never validated — ID token replay attack |  |
| 69 | 2026-04-29 | GHSA-f6x8-65q6-j9m9 | CVE-2026-42230 | npm | n8n | n8n has Open Redirect in MCP OAuth Consent Flow |  |
| 70 | 2026-04-29 | GHSA-p9w9-87c8-m235 | CVE-2026-41670 | Packagist | admidio/admidio | Admidio Sends SAML Response to Unvalidated Assertion Consumer Service URL from AuthnRequest |  |
| 71 | 2026-04-30 | GHSA-f6qq-3m3h-4g42 | CVE-2026-42560 | Go | github.com/go-pkgz/auth, github.com/go-pkgz/auth/v2 | auth: Patreon provider assigns the same local user ID to every authenticated Patreon account, enabling cross‑u |  |
| 72 | 2026-05-04 | GHSA-rpfr-x88x-xwcw | CVE-2026-42571 | Go | github.com/pelicanplatform/pelican | Pelican Web UI Affected by a Privilege Escalation Attack |  |
| 73 | 2026-05-05 | GHSA-5w8w-26ch-v5cw | CVE-2026-43875 | Packagist | wwbn/avideo | AVideo: Password Hash Leak in MobileManager OAuth Redirect URL Enables Account Takeover |  |
| 74 | 2026-05-05 | GHSA-7jrr-xw9c-mj39 | CVE-2026-42220 | Go | github.com/0xJacky/Nginx-UI | Nginx-UI: Authenticated settings disclosure exposes node.secret and enables trusted-node authentication abuse, |  |
| 75 | 2026-05-05 | GHSA-9hmg-827w-9rhj | CVE-2026-41164 | Go | github.com/nuts-foundation/nuts-node | nuts-node has JWT type confusion in v1 access token introspection that allows VP replay as access token |  |
| 76 | 2026-05-05 | GHSA-qpgq-5g92-j5q8 | CVE-2026-42207 | Packagist | openmage/magento-lts | Magento LTS Vulnerable to Open Redirect via Unvalidated `uenc` Parameter in `stockAction()` |  |
| 77 | 2026-05-05 | GHSA-vvvv-983w-r7pv | CVE-2026-42565 | npm | @workos/authkit-session | @workos/authkit-session has an Open Redirect via state-derived redirect target |  |
| 78 | 2026-05-06 | GHSA-84jc-3hj2-hwc7 | - | crates.io | kanidmd_lib | kanidmd_lib: Image upload validators run before authorization; PNG validator panics on malformed input |  |
| 79 | 2026-05-06 | GHSA-pjv4-3c63-699f | CVE-2026-42602 | Go | github.com/open-telemetry/opentelemetry-collector-contrib/ex | opentelemetry-collector-contrib's azureauthextension Authenticate method does not validate bearer tokens, allo |  |
| 80 | 2026-05-07 | GHSA-p64j-f4x9-wq66 | - | Go | github.com/lin-snow/Ech0 | Ech0's OAuth redirect URI validation ignores path component, enables exchange-code theft |  |
| 81 | 2026-05-08 | GHSA-27ph-8q4f-h7m7 | CVE-2026-44318 | Go | github.com/free5gc/bsf | free5GC's BSF concurrent PUT /nbsf-management/v1/subscriptions/{subId} crashes the BSF process via concurrent  |  |
| 82 | 2026-05-08 | GHSA-3p28-73q7-45xp | CVE-2026-44326 | Go | github.com/free5gc/nef | free5GC's NEF 3gpp-traffic-influence API is unauthenticated; missing or forged bearer tokens can create, read, |  |
| 83 | 2026-05-08 | GHSA-3x8w-4f7p-xxc2 | CVE-2026-44552 | PyPI | open-webui | Open WebUI: Redis Cache Keys tool_servers and terminal_servers Missing Instance Prefix Enable Cross-Instance C |  |
| 84 | 2026-05-08 | GHSA-44qj-cghf-9p97 | CVE-2026-44321 | Go | github.com/free5gc/smf | free5GC's SMF UPI POST /upi/v1/upNodesLinks exits the SMF process on overlapping UE pools (unauthenticated, re |  |
| 85 | 2026-05-08 | GHSA-4rqf-grm6-vf75 | CVE-2026-44323 | Go | github.com/free5gc/udr | free5GC's UDR nudr-dr DELETE amf-subscriptions panics on missing subsId when UE state exists (nil pointer dere |  |
| 86 | 2026-05-08 | GHSA-5f62-53r8-qrqf | CVE-2026-44315 | Go | github.com/free5gc/nef | free5GC's NEF 3gpp-pfd-management API is unauthenticated; forged bearer tokens can create, read, and delete PF |  |
| 87 | 2026-05-08 | GHSA-95c3-6vvw-4mrq | CVE-2026-44428 | Go | github.com/modelcontextprotocol/registry | MCP Registry's GitHub OIDC tokens are replayable across registry deployments due to shared audience |  |
| 88 | 2026-05-08 | GHSA-f8qv-7x5w-qr48 | CVE-2026-44325 | Go | github.com/free5gc/nrf | free5GC NRF: type-confusion panic in POST /oauth2/token structured-form parser via Reflect.Set on incompatible |  |
| 89 | 2026-05-08 | GHSA-jqfc-gwj5-3w63 | CVE-2026-44324 | Go | github.com/free5gc/udr | free5GC's UDR nudr-dr DELETE amf-subscriptions panics on missing UE state via nil interface type assertion (si |  |
| 90 | 2026-05-08 | GHSA-p9mg-74mg-cwwr | CVE-2026-44328 | Go | github.com/free5gc/smf | free5GC's SMF UPI DELETE /upi/v1/upNodesLinks/{ref} panics on AN-node deletion via nil UPF dereference; unauth |  |
| 91 | 2026-05-08 | GHSA-rwww-x45w-p52w | CVE-2026-44330 | Go | github.com/free5gc/nef | free5GC's NEF nnef-pfdmanagement API is unauthenticated; forged bearer tokens can read PFD data and create/del |  |
| 92 | 2026-05-08 | GHSA-wqfh-gq79-j8mf | CVE-2026-44320 | Go | github.com/free5gc/nef | free5GC's NEF nnef-callback route group is unauthenticated; forged callback requests are accepted into the pro |  |
| 93 | 2026-05-08 | GHSA-wwqh-7jm5-gj7w | CVE-2026-44317 | Go | github.com/free5gc/pcf | free5GC's PCF npcf-policyauthorization POST /app-sessions panics on suppFeat=1 with missing AfRoutReq via nil  |  |
| 94 | 2026-05-09 | GHSA-8jr5-6gvj-rfpf | CVE-2026-44895 | npm | @yoda.digital/gitlab-mcp-server | @yoda.digital/gitlab-mcp-server's SSE transport has no authentication and wildcard CORS, exposing all 86 GitLa |  |
| 95 | 2026-05-11 | GHSA-9mqq-jqxf-grvw | CVE-2026-44336 | PyPI | PraisonAI | PraisonAI MCP `tools/call` path-traversal => RCE via Python `.pth` injection |  |
| 96 | 2026-05-11 | GHSA-qqcj-rghw-829x | CVE-2026-27478 | Maven | io.unitycatalog:unitycatalog-server | Unity Catalog has a JWT Issuer Validation Bypass tht Allows Complete User Impersonation |  |
| 97 | 2026-05-12 | GHSA-c73c-x77g-854r | CVE-2026-42073 | npm | @gitlawb/openclaude | OpenClaude MCP OAuth Callback: State Check Bypass via error Param Leads to DoS |  |
| 98 | 2026-05-13 | GHSA-j274-39qw-32c9 | CVE-2026-44738 | Packagist | getgrav/grav | Grav: Twig sandbox allows editor-role users to exfiltrate all plugin secrets via Config::toArray() |  |
| 99 | 2026-05-13 | GHSA-r95x-qfjj-fjj2 | CVE-2026-44681 | PyPI | authlib | Authlib OIDC Implicit/Hybrid Authorization Vulnerable to Open Redirect |  |
| 100 | 2026-05-14 | GHSA-24c9-2m8q-qhmh | CVE-2026-45338 | PyPI | open-webui | Open WebUI Vulnerable to SSRF via OAuth Profile Picture URL in _process_picture_url (oauth.py) |  |
| 101 | 2026-05-14 | GHSA-h3ww-q6xx-w7x3 | CVE-2026-45675 | PyPI | open-webui | Open WebUI: LDAP and OAuth First-User Race Condition Allows Multiple Admin Accounts |  |
| 102 | 2026-05-15 | GHSA-wxw3-q3m9-c3jr | - | npm | better-auth | Better Auth: OAuth callback accepts mismatched `state` when cookie-backed state storage is used without PKCE |  |
| 103 | 2026-05-19 | GHSA-4x37-hw65-52w8 | CVE-2026-37979 | Maven | org.keycloak:keycloak-services | Keycloak: Information disclosure via OIDC token introspection endpoint audience bypass |  |
| 104 | 2026-05-19 | GHSA-hf67-5vvq-fm3r | CVE-2026-7507 | Maven | org.keycloak:keycloak-services | Keycloak: Session fixation in OIDC login flow that can lead to account takeover |  |
| 105 | 2026-05-21 | GHSA-34r5-q4jw-r36m | CVE-2026-46490 | npm | samlify | samlify: XML Injection in AttributeValue Allows Privilege Escalation in Signed SAML Assertions |  |
| 106 | 2026-05-22 | GHSA-97r5-pg8x-p63p | CVE-2026-46715 | PyPI | Flask-Security-Too | Flask-Security-Too OAuth reauthentication freshness bypass via cross-   user OAuth identity acceptance |  |
| 107 | 2026-05-23 | GHSA-99gv-2m7h-3hh9 | CVE-2026-46716 | Go | github.com/nezhahq/nezha | Nezha Monitoring: RoleMember can run shell on every server (cross-tenant RCE) via POST /api/v1/cron |  |
| 108 | 2026-05-27 | GHSA-29fc-p6c4-24cg | CVE-2026-45069 | Packagist | symfony/security-http, symfony/symfony | Symfony's OidcTokenHandler Accepts JWTs Missing aud/iss/exp Claims |  |
| 109 | 2026-05-29 | GHSA-xg76-5qj2-2hhv | CVE-2026-47229 | Packagist | admidio/admidio | Admidio: CSRF in SSO client `enable` action toggles SAML/OIDC clients without token validation |  |
| 110 | 2026-06-04 | GHSA-4x3x-869w-xx3m | CVE-2026-48012 | Packagist | shopware/core, shopware/platform | Shopware SSO referer trust leading to an arbitrary redirect target |  |
| 111 | 2026-06-05 | GHSA-5x9f-6vg5-qg4m | CVE-2026-45720 | Go | github.com/siderolabs/omni | Omni has a TOCTOU race condition that allows multiple concurrent uses of a single-use SAML session token |  |
| 112 | 2026-06-08 | GHSA-273q-qgh5-wrj6 | CVE-2026-47725 | Go | github.com/juev/nebula-mesh | nebula-mesh's web UI lacks CSRF tokens on /ui/* mutating endpoints |  |
| 113 | 2026-06-08 | GHSA-w8p2-r796-3vmq | CVE-2026-41479 | PyPI | authlib | Authlib OAuth 2.0 has Open Redirect in Authorization API that allows attacker-controlled redirect_uri through  |  |
| 114 | 2026-06-10 | GHSA-4r8w-73jc-3m7q | CVE-2026-41008 | Maven | org.springframework.security:spring-security-oauth2-authoriz | Spring Security OAuth2 Authorization Server: Authorization endpoint performs insufficient validation of the re |  |
| 115 | 2026-06-10 | GHSA-g759-4pxw-6692 | CVE-2026-48032 | npm | @hulumi/policies | @hulumi/policies bypasses IAM-role policy checks when the role trusts multiple OIDC providers |  |
| 116 | 2026-06-10 | GHSA-rqfj-vv8r-xhqc | CVE-2026-48058 | Go | github.com/juev/nebula-mesh | nebula-mesh: Session and OIDC state cookies lack the Secure attribute |  |
| 117 | 2026-06-12 | GHSA-9mrv-8pvf-hf4m | CVE-2026-50627 | Maven | org.apache.cxf:cxf-rt-rs-security-oauth2 | Apache CXF OAuth2 Missing JWT Audience and Issuer Validation in Access Token Validator |  |
| 118 | 2026-06-12 | GHSA-9wcp-79g5-5c3c | - | Maven | com.appsmith:server | Appsmith Super User Creation Race Condition Allows Multiple Instance Administrators |  |
| 119 | 2026-06-12 | GHSA-wxq7-x3qp-vcr8 | CVE-2026-48147 | npm | @budibase/backend-core | Budibase: Unanchored Regex in `matchers.ts` Allows CSRF Bypass via Query String Injection in Budibase Worker  |  |
| 120 | 2026-06-15 | GHSA-993g-76c3-p5m4 | CVE-2026-48522 | PyPI | PyJWT | PyJWKClient: missing scheme allowlist enables CVE-2024-21643-class SSRF + token forgery via file://, ftp://, d |  |
| 121 | 2026-06-15 | GHSA-jq35-7prp-9v3f | CVE-2026-48523 | PyPI | pyjwt | PyJWT: Algorithm allow-list bypass when decoding with `PyJWK` / `PyJWKClient` keys |  |
| 122 | 2026-06-17 | GHSA-226f-f24g-524w | CVE-2026-54008 | PyPI | open-webui | Open WebUI: Redirect-Bypass SSRF in OAuth `_process_picture_url` (incomplete-fix sibling of CVE-2026-45401) |  |
| 123 | 2026-06-17 | GHSA-664h-gpgq-h6xx | - | npm | n8n | n8n: Wrong OAuth Scope on Evaluation Test Runs Endpoints |  |
| 124 | 2026-06-18 | GHSA-4qq2-2j2x-x62c | CVE-2026-57134 | npm | praisonai | npm PraisonAI MCPSecurity Basic/OAuth authentication policies accept invalid credentials without validation |  |
| 125 | 2026-06-18 | GHSA-wcpr-6g7x-p44r | CVE-2026-11718 | Go | github.com/googleapis/mcp-toolbox | googleapis/mcp-toolbox: authentication bypass vulnerability in the generic opaque token validation path (valid |  |
| 126 | 2026-06-19 | GHSA-48pq-2xq3-c2m4 | CVE-2026-54781 | NuGet | CoreWCF.Primitives | CoreWCF: SAML SubjectConfirmation methods and holder-of-key proof keys are not enforced |  |
| 127 | 2026-06-19 | GHSA-hcxc-wf8j-23hv | CVE-2026-55689 | Go | github.com/openfga/openfga | OpenFGA: OIDC audience validation skipped when --authn-oidc-audience is unset |  |
| 128 | 2026-06-19 | GHSA-jr33-mw75-7j8f | CVE-2026-55837 | PyPI | dbt-mcp | dbt MCP Server: Unauthenticated OAuth Context Endpoint Leaks dbt Platform Tokens |  |
| 129 | 2026-06-22 | GHSA-35c4-rvc8-frhm | CVE-2026-50137 | npm | @budibase/server | Budibase: POST /api/attachments/:datasourceId/url is unauthenticated and lets anonymous callers mint S3 PUT pr |  |
| 130 | 2026-06-22 | GHSA-cq9c-6w48-qmfg | CVE-2026-49229 | npm | @actual-app/sync-server | @actual-app/sync-server: Disabled OpenID users keep access through existing session tokens |  |
| 131 | 2026-06-22 | GHSA-fq9h-c788-fx73 | CVE-2026-44203 | Maven | org.openidentityplatform.openam:openam-oauth2 | OpenAM has pre-auth Reflected XSS in OAuth2 / OIDC response_mode=form_post via state parameter (FormPostRespon |  |
| 132 | 2026-06-26 | GHSA-5c25-7vpj-9mqh | CVE-2026-53519 | Go | github.com/nezhahq/nezha | Nezha Monitoring: Pre-auth path traversal via /dashboard.. prefix confusion leaks jwt_secret_key |  |
| 133 | 2026-06-26 | GHSA-9rc6-8cjv-rcvx | CVE-2026-53523 | Go | github.com/nezhahq/nezha | Nezha Monitoring: OAuth2 Redirect URL — Host Header Injection |  |
| 134 | 2026-06-30 | GHSA-f5mr-q85p-6hh6 | CVE-2026-49478 | Go | github.com/sigstore/fulcio | Fulcio has OIDC Discovery Redirect Following Allows SSRF and JWKS Substitution for Meta-Issuer Paths, with Kub |  |
| 135 | 2026-07-02 | GHSA-6929-8p9f-26jx | CVE-2026-49283 | Packagist | simplesamlphp/saml2, simplesamlphp/saml2-legacy | SimpleSAMLphp HTTP-Artifact TLS validator confusion allows cross-IdP authentication bypass |  |
| 136 | 2026-07-02 | GHSA-84hp-mqvj-3p8h | CVE-2026-50027 | PyPI | mcp-memory-service | mcp-memory-service: Missing Authentication on Document API Endpoints Allows Unauthenticated Memory Read/Write/ |  |
| 137 | 2026-07-02 | GHSA-q8r6-xj3f-wrrm | CVE-2026-49284 | Packagist | simplesamlphp/simplesamlphp | SimpleSAMLphp SP accepts a response from an unexpected IdP when unsigned `Response/InResponseTo` is combined w |  |
| 138 | 2026-07-07 | GHSA-26v7-h57m-gh9m | CVE-2026-44342 | Go | github.com/QuantumNous/new-api | New API is vulnerable to CSRF through user email binding |  |
| 139 | 2026-07-07 | GHSA-392p-2q2v-4372 | CVE-2026-53517 | npm | @better-auth/oauth-provider, better-auth | Better Auth: OAuth refresh-token rotation forks the token family on concurrent redemption |  |
| 140 | 2026-07-07 | GHSA-86j7-9j95-vpqj | - | npm | better-auth | Better Auth has stored XSS in the auth-server origin via javascript: redirect_uri in oidc-provider and mcp |  |
| 141 | 2026-07-07 | GHSA-f66q-9rf6-8795 | - | PyPI | Flask-Security-Too | Flask-Security-Too: WebAuthn reauthentication freshness bypass via cross-user assertion |  |
| 142 | 2026-07-07 | GHSA-fmh4-wcc4-5jm3 | CVE-2026-53514 | npm | better-auth | Better Auth vulnerable to unauthorized invitation acceptance via unverified email match in organization plugin |  |
| 143 | 2026-07-07 | GHSA-p2fr-6hmx-4528 | - | npm | @better-auth/oauth-provider | @better-auth/oauth-provider may provide access tokens for unauthorized audiences via unbound resource indicato |  |
| 144 | 2026-07-08 | GHSA-6h3c-r723-7fx3 | CVE-2026-49464 | Maven | nl.nl-portal:taak | NL Portal: IDOR allows any authenticated user to complete and tamper with another user's taak |  |
| 145 | 2026-07-10 | GHSA-h29v-hj44-q8cv | CVE-2026-54072 | Go | github.com/authorizerdev/authorizer | Authorizer: Unvalidated redirect_uri in /authorize leaks OAuth2 tokens to attacker-controlled URL |  |
| 146 | 2026-07-14 | GHSA-m3cx-mwpg-32jg | CVE-2026-55512 | Go | github.com/forgekeep/nebula-mesh | nebula-mesh: Unauthenticated OIDC login endpoint allocates unbounded in-memory state entries without rate limi |  |
| 147 | 2026-07-15 | GHSA-pr64-jmmf-jp54 | CVE-2026-58196 | Go | github.com/stacklok/toolhive | ToolHive: SSRF in remote MCP server authentication discovery (host-side, bypasses container isolation) |  |
| 148 | 2026-07-16 | GHSA-jpw9-pfvf-9f58 | CVE-2026-52869 | PyPI | mcp | MCP Python SDK: HTTP transports serve session requests without verifying the authenticated principal |  |
| 149 | 2026-07-17 | GHSA-45gf-fjxp-cjpq | CVE-2026-54549 | PyPI | meta-ads-mcp | meta-ads-mcp: Server-Side Request Forgery (SSRF) in `upload_ad_image` via Unrestricted `image_url` Fetch |  |
| 150 | 2026-07-20 | GHSA-xj6q-8x83-jv6g | CVE-2026-67314 | npm | axios | Axios: Prototype pollution auth subfields can inject Basic auth |  |
| 151 | 2026-07-21 | GHSA-2fcr-jfvc-vgg2 | CVE-2026-58314 | Go | code.gitea.io/gitea | Gitea: Two SSRF findings |  |
| 152 | 2026-07-21 | GHSA-g9g6-qhrc-p3qc | CVE-2026-58422 | Go | code.gitea.io/gitea | Gitea: Improper authorization on OAuth sign-in callback silently re-enables administrator-disabled accounts |  |
| 153 | 2026-07-21 | GHSA-vrhc-jjfc-m3m3 | CVE-2026-55987 | Go | code.gitea.io/gitea | Gitea: OAuth2 sign-in reactivates an administrator-deactivated account on auth sources without refresh tokens  |  |
| 154 | 2026-07-21 | GHSA-vxv2-8j6r-pcpg | CVE-2026-58425 | Go | code.gitea.io/gitea | Gitea: OAuth token introspection returns metadata of tokens issued to other clients (RFC 7662 section 4 violat |  |
| 155 | 2026-07-22 | GHSA-7p3p-8qv8-m2vh | CVE-2026-6790 | Maven | org.eclipse.jetty:jetty-server | Eclipse Jetty: HTTP Authority/Host mismatch |  |
| 156 | 2026-07-23 | GHSA-x445-f3h2-j279 | CVE-2026-73419 | npm | @auth/core, next-auth | Auth.js: OAuth state, nonce, and PKCE check cookies are not bound to the provider that created them |  |
| 157 | 2026-07-24 | GHSA-38hq-7x33-php4 | CVE-2026-73563 | npm | @backstage/plugin-auth-backend | @backstage/plugin-auth-backend: Unauthenticated OAuth account takeover via `redirect_uri` allowlist bypass |  |
| 158 | 2026-07-24 | GHSA-855v-hq7w-jmjw | CVE-2026-59219 | PyPI | open-webui | Open WebUI: Realtime endpoints accept Redis-revoked JWTs after signout/backchannel logout |  |
| 159 | 2026-07-24 | GHSA-cmwh-g2h8-c222 | - | Packagist | poweradmin/poweradmin | Poweradmin: OIDC `sub` collation bypass in Poweradmin leading to account takeover |  |
| 160 | 2026-07-24 | GHSA-hp6v-6jw7-gv2f | CVE-2026-73302 | npm | @budibase/server |  Budibase: OIDC SSO account takeover: incoming identity linked by email without checking email_verified |  |
| 161 | 2026-07-24 | GHSA-hr66-5mqr-8mpx | CVE-2026-73406 | npm | @budibase/server |  Budibase: Unauthenticated user information disclosure via public tenant user lookup endpoint |  |
| 162 | 2026-07-24 | GHSA-rjg6-39jm-rgg4 | - | npm | @better-auth/scim | @better-auth/scim: account takeover and stale access via SCIM provider-id collision |  |
| 163 | 2026-07-24 | GHSA-v6w6-358x-2433 | - | Go | github.com/cloudreve/Cloudreve/v3, github.com/cloudreve/Clou | Cloudreve Admin.Read OAuth tokens can trigger server-side node test requests |  |
| 164 | 2026-07-24 | GHSA-vqxv-6xrh-49cp | CVE-2026-62280 | Maven | org.openidentityplatform.openam:openam-oauth2 | OpenAM Reflected XSS in the OAuth2/OIDC `wap` consent page |  |
| 165 | 2026-07-28 | GHSA-3735-5339-xfwx | CVE-2026-54588 | Packagist | poweradmin/poweradmin | Poweradmin has Host Header Injection in OIDC redirect_uri, SAML ACS/SLO URL, and Logout Redirect Construction. |  |
| 166 | 2026-07-28 | GHSA-hp74-gm6m-2qm5 | - | Go | github.com/pocket-id/pocket-id/backend | Pocket ID has a reauthentication bypass via one-time access token login — passkey step-up requirement defeated |  |
| 167 | 2026-07-28 | GHSA-pp92-crg2-gfv9 | CVE-2026-54603 | RubyGems | oauth2 | OAuth2::Client#request: Protocol-relative redirect Location overrides authority, leaking bearer Authorization  |  |
| 168 | 2026-07-28 | GHSA-prq8-7wvh-44qh | CVE-2026-54605 | RubyGems | oauth | OAuth: Cross-origin token-request redirects can expose signed request metadata |  |
| 169 | 2026-07-28 | GHSA-w6p7-2fxx-4f44 | CVE-2026-43983 | Go | github.com/pocket-id/pocket-id/backend | Pocket ID: OIDC refresh token flow bypasses authorization revocation, account disabling, and group restriction |  |
| 170 | 2026-07-29 | GHSA-8hm4-r66f-29wr | CVE-2026-52841 | Packagist | alextselegidis/easyappointments | Easy!Appointments: Authorization bypass in Google OAuth provider binding lets any backend user rebind a peer p |  |
| 171 | 2026-07-30 | GHSA-xpxj-f2fm-rqch | CVE-2026-67437 | Go | github.com/OliveTin/OliveTin | OliveTin: Unauthenticated DoS via OAuth2 State Memory Exhaustion (Unbounded Map Growth) |  |
| 172 | 2026-08-04 | GHSA-rq84-p6rr-vf89 | CVE-2026-70482 | PyPI | open-webui | Open WebUI: Account takeover via OAuth token exchange accepting tokens issued to any client |  |
| 173 | 2026-08-04 | GHSA-wch5-xp77-fxg4 | CVE-2026-70474 | npm | flowise | Flowise: Cross-Workspace OAuth2 Credential Metadata Leak |  |
| 174 | 2026-08-14 | GHSA-fpmh-vx4h-xc33 | CVE-2026-53660 | Maven | org.openidentityplatform.openam:openam-core | OpenAM Insecure SSO Cookie Initialization |  |
| 175 | 2026-08-17 | GHSA-8g4w-4ffg-8vgx | CVE-2026-56677 | npm | 9router | 9Router: Authenticated Server-Side Request Forgery (SSRF) via OIDC Provider Test Endpoint |  |
| 176 | 2026-08-17 | GHSA-m44r-7c5h-m6mj | CVE-2026-53728 | npm | @medplum/core | Medplum: Improper Validation of Redirect URI in External Auth Callback allows Authorization Code Leakage |  |
| 177 | 2026-08-17 | GHSA-m5w8-4gq2-6f8x | - | npm | vm2 | vm2: NodeVM `builtin: ['*']` exposes `os` and `dns` — process-wide observability reads AND writes that hijack  |  |
| 178 | 2026-08-20 | GHSA-qqff-5854-px68 | CVE-2026-55149 | Go | github.com/vouch/vouch-proxy | vouch-proxy has an Unbounded Multipart Cookie Allocation DoS |  |
| 179 | 2026-08-25 | GHSA-ppx3-28rw-8fpf | CVE-2026-12210 | PyPI | utcp-gql, utcp-websocket | utcp-gql SSRF: CVE-2026-44661 fix not applied to the GraphQL and WebSocket plugins |  |
| 180 | 2026-08-27 | GHSA-6hx8-3wjj-gr8g | CVE-2026-54770 | PyPI | webob | WebOb: Open redirect in Location header normalization via leading C0 control / space characters |  |
| 181 | 2026-08-28 | GHSA-2wvm-8mvp-22qv | CVE-2026-55834 | Go | github.com/pocket-id/pocket-id/backend | Pocket-ID has an Open Redirect on the OIDC /authorize page via unvalidated redirect_uri with prompt=none |  |
| 182 | 2026-08-28 | GHSA-334q-h5g3-fpxv | CVE-2026-55784 | Go | github.com/free5gc/ausf | free5GC AUSF authentication contexts can be overwritten by concurrent requests for the same SUPI |  |
| 183 | 2026-08-28 | GHSA-rxpg-wjf8-qv9c | CVE-2026-55549 | Maven | org.yamcs:yamcs-core | Yamcs has Reflected XSS in the URL of the Authorize Endpoint |  |
| 184 | 2026-08-31 | GHSA-fm3f-ch8h-qw8q | CVE-2026-81888 | npm | @hono/oauth-providers | @hono/oauth-providers: OAuth state check fails open on omitted state, enabling login CSRF and forced account l |  |
| 185 | 2026-09-10 | GHSA-3g9q-v48f-hh9w | CVE-2026-87011 | PyPI | open-webui | Open WebUI: Unauthenticated requests can stall the server via uncached OIDC fetches in back-channel logout |  |
| 186 | 2026-09-10 | GHSA-hf57-cqmx-p4gr | CVE-2026-88062 | npm | omniroute |  OmniRoute ACP Custom-Agent Remote Code Execution (RCE) |  |
| 187 | 2026-09-11 | GHSA-rqx4-3f6q-3x2v | CVE-2026-59148 | npm | @mockoon/cli, @mockoon/commons-server | @Mockoon/commons-server: Unauthenticated admin API + wildcard CORS allows mock-state hijack and secret theft |  |
| 188 | 2026-09-14 | GHSA-vrh8-c9cm-wh8v | CVE-2026-56668 | Go | github.com/zitadel/zitadel | ZITADEL: Unauthorized Token Privilege Escalation in OAuth2 Token Exchange |  |
| 189 | 2026-09-15 | GHSA-rf68-8gjr-36q7 | - | Go | github.com/nezhahq/nezha | Nezha: OAuth2 redirect_uri Host header injection regression when dashboard_host is empty |  |
| 190 | 2026-09-18 | GHSA-jgh3-fggc-mcpm | - | Go | github.com/obot-platform/obot | Obot: Server-Side Request Forgery via remote MCP server URL |  |
| 191 | 2026-09-18 | GHSA-xwmw-prc4-v3cr | - | Go | github.com/obot-platform/obot | Obot: OAuth Dynamic Client Registration Enables API Token Theft via Audience Confusion |  |
| 192 | 2026-09-21 | GHSA-phg3-3g28-wq9v | CVE-2026-61687 | Go | github.com/hatchet-dev/hatchet | Hatchet - Unauthenticated OAuth state CSRF / login-CSRF via empty-state collision in ValidateOAuthState |  |
| 193 | 2026-09-22 | GHSA-328g-jx67-v94g | CVE-2026-77560 | Go | github.com/tinyauthapp/tinyauth | Tinyauth: forward-auth per-app ACL is matched case-sensitively against the (case-insensitive) hostname, lettin |  |
| 194 | 2026-09-22 | GHSA-8fcf-v89g-xpg6 | CVE-2026-88010 | Go | github.com/traefik/traefik, github.com/traefik/traefik/v3 | Traefik: BasicAuth singleflight coalescing reintroduces an unauthenticated username-enumeration timing oracle |  |
| 195 | 2026-09-22 | GHSA-g2r2-3j32-j27x | CVE-2026-77272 | PyPI | mcp-atlassian | MCP Atlassian: Reflected XSS in OAuth Setup Callback Handler |  |
| 196 | 2026-09-22 | GHSA-g5xv-mhgm-v5f6 | CVE-2026-77250 | PyPI | mcp-atlassian | MCP Atlassian: OAuth fallback token storage writes plaintext access and refresh tokens with group-readable per |  |
| 197 | 2026-09-22 | GHSA-w89x-c962-c44g | CVE-2026-77637 | Go | github.com/cloudreve/Cloudreve/v4 | Cloudreve: Privilege Scope Bypass: State-Mutating Admin Operations Accessible via Read-Only OAuth Scope |  |
| 198 | 2026-09-22 | GHSA-wrhw-j3f9-8vc6 | CVE-2026-77244 | PyPI | mcp-atlassian | [mcp-atlassian] Authentication bypass in HTTP transport: AtlassianOpaqueTokenVerifier accepts any non-empty to |  |
| 199 | 2026-09-23 | GHSA-6mwv-4mrm-5p3m | CVE-2026-56678 | npm | 9router | 9router: Kiro region injection allows authenticated SSRF with Authorization header forwarding |  |
| 200 | 2026-09-24 | GHSA-x7qq-23vw-7pfg | CVE-2026-57177 | PyPI | social-auth-core | social-auth-core has Login CSRF via Missing State Parameter in LoginRadius Backend |  |
| 201 | 2026-10-02 | GHSA-3cc2-h3v6-rqpq | CVE-2026-74802 | Go | github.com/siyuan-note/siyuan/kernel | SiYuan: Cross-Site WebSocket Hijacking on the admin-only network proxy endpoint (`/ws/network/proxy`) via expl |  |
| 202 | 2026-10-05 | GHSA-jxw3-mjmx-3pqm | CVE-2026-9205 | PyPI | langflow | Langflow: Weak Fernet Key via random.seed() |  |
| 203 | 2026-10-06 | GHSA-6qxp-vccf-f47h | CVE-2026-104850 | npm | @modelcontextprotocol/client, @modelcontextprotocol/sdk | MCP TypeScript SDK: OAuth client could send credentials to an authorization server chosen by the MCP server |  |
| 204 | 2026-10-08 | GHSA-5hjw-83fp-phq9 | CVE-2026-107723 | npm | fast-jwt | fast-jwt : Silent claim-validator bypass when JWT payload is a JSON array |  |
| 205 | 2026-10-09 | GHSA-v3p6-34mc-hj7v | CVE-2026-57458 | Go | code.vikunja.io/api | Vikunja: Scoped API token can mint unrestricted OAuth session credentials |  |
| 206 | 2026-10-09 | GHSA-xv7q-fvmc-jx96 | CVE-2026-62367 | Go | code.vikunja.io/api | Vikunja: OIDC email-fallback account linking ignores email_verified, enabling local-account takeover |  |
| 207 | 2026-10-15 | GHSA-44xr-mrhh-qm78 | CVE-2026-84312 | Go | github.com/0xJacky/Nginx-UI | Nginx UI: Casdoor SSO callback uses a constant `state` parameter (login CSRF) |  |
| 208 | 2026-10-15 | GHSA-526j-582w-7fm9 | CVE-2026-62322 | PyPI | social-auth-core | Python Social Auth: Login CSRF in LINE backend (LineOAuth2) — missing OAuth state validation (incomplete fix o |  |
| 209 | 2026-10-19 | GHSA-953h-535j-jg2v | - | Go | github.com/envoyproxy/ai-gateway | agent-router: MCP session resume does not verify the embedded anti-hijacking subject; default Helm seed makes  |  |
| 210 | 2026-10-23 | GHSA-vqqp-x5qm-5qp4 | - | PyPI | fastmcp, fastmcp-slim | FastMCP MCP client wrappers construct M2M OAuth providers without issuer binding — client secret redirectable  |  |
| 211 | 2026-10-27 | GHSA-965c-763c-88jm | CVE-2026-114607 | npm | better-auth | better-auth: OAuth state can be used as a Magic Link to sign in as another user |  |
| 212 | 2026-10-27 | GHSA-c5mf-xmp2-59rc | CVE-2026-114617 | PyPI | authlib | Authlib: ID token can disable its own nonce validation via the nonce_supported claim |  |
| 213 | 2026-10-27 | GHSA-fch4-3c6x-j4gc | CVE-2026-114618 | PyPI | authlib | Authlib: Default JWT bearer grant accepts assertions for the wrong audience |  |
| 214 | 2026-10-27 | GHSA-jj7h-c3hg-m23x | CVE-2026-114614 | PyPI | authlib | Authlib: is_secure_transport() loopback exemption can be bypassed with a userinfo component, allowing cleartex |  |
| 215 | 2026-10-27 | GHSA-q686-2qmg-hqc7 | CVE-2026-114619 | PyPI | authlib | Authlib: OpenID implicit grant checks raw scope instead of allowed scope before issuing ID tokens |  |
| 216 | 2026-10-27 | GHSA-r4xp-prcw-77qf | - | npm | better-auth | better-auth: OAuth Proxy lets an attacker sign in as another user |  |
| 217 | 2026-10-27 | GHSA-x4rv-c3wx-4cr8 | CVE-2026-114620 | PyPI | authlib | Authlib: Unvalidated request_uri fetch in JWT-secured authorization request (JAR) leading to SSRF |  |
| 218 | 2026-10-28 | GHSA-h2r5-x5m7-3935 | CVE-2026-115910 | PyPI | social-auth-core | Python Social Auth: OpenID Connect nonce is not bound to the browser session, so a stolen authorization code l | development |
| 219 | 2026-10-30 | GHSA-7984-qgvg-3j9c | CVE-2026-118669 | PyPI | oauthlib | OAuthLib: Token grants can use attacker-supplied client_id for authorization after authenticating a different  |  |
| 220 | 2026-11-09 | GHSA-f42p-wjw5-97qh | CVE-2026-102289 | PyPI | zizmor | zizmor: Debug logging prints available GitHub credentials in cleartext |  |
| 221 | 2026-11-09 | GHSA-q4xm-p75h-h9p3 | CVE-2026-62662 | Go | github.com/pocket-id/pocket-id/backend | Pocket ID: The client credentials grant allows any OIDC client to obtain tokens for arbitrary audiences |  |
| 222 | 2026-11-09 | GHSA-rm8c-2cv8-jwf6 | CVE-2026-115770 | Go | github.com/pocket-id/pocket-id/backend | Pocket ID: Email verification token remains valid after address change, enabling arbitrary verified-email spoo |  |
| 223 | 2026-11-10 | GHSA-62m9-f875-rqw6 | CVE-2026-102894 | PyPI | gpustack | GPUStack: SAML callback trusts an unverified SAMLResponse, allowing authentication bypass and account takeover |  |
| 224 | 2026-11-16 | GHSA-w553-pwx6-3mg9 | CVE-2026-63182 | Packagist | litesaml/lightsaml | lightsaml allows Signature wrapping bypass |  |
| 225 | 2026-11-17 | GHSA-r7hw-jx6r-756g | CVE-2026-110782 | Packagist | simplesamlphp/saml2 | SAML2: Incomplete fix of CVE-2026-49283: unsigned embedded Response bypasses HTTP-Artifact signature verificat |  |
| 226 | 2026-11-19 | GHSA-5hj8-q7fv-qrj6 | CVE-2026-128073 | Go | github.com/russellhaering/gosaml2 | gosaml2: Unauthenticated panic decrypting an EncryptedAssertion with a short or empty CipherValue |  |
| 227 | 2026-11-19 | GHSA-8fh7-7q4q-cq52 | CVE-2026-75521 | Go | miren.dev/runtime | Miren Runtime: Authentication bypass in RPC layer: unverified TLS client certificates grant cluster superuser  |  |
| 228 | 2026-11-19 | GHSA-qx49-fqc8-xw99 | CVE-2026-115563 | PyPI | mcp | Model Context Protocol Python SDK: OAuth client could send credentials to an authorization server chosen by th |  |
| 229 | 2026-12-04 | GHSA-7vw6-2xxx-fch6 | CVE-2026-145370 | Go | istio.io/istio | Istio: Control-plane DoS via unbounded JWKS fetch in `RequestAuthentication` |  |
| 230 | 2026-12-08 | GHSA-68x5-h4fj-7x4j | CVE-2026-97388 | Packagist | sylius/paypal-plugin | Syliud PayPal Plugin: Access token leak and SSRF via unauthenticated PayPal refund webhook |  |
| 231 | 2026-12-08 | GHSA-qchf-7rv9-8wmm | CVE-2026-145478 | npm | @wbce-d9/api | d9: OpenID login's arbitrary query parameters override `redirect_uri`, `state`, `nonce` and `code_challenge` |  |
