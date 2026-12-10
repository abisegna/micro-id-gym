# Survey of related-work tools: can they be run on our five Client-side cases?

The five cases: fastapi-sso CVE-2025-14546 (state not checked), better-auth CVE-2026-67335 (mismatched state accepted, state
in cookie), Authlib CVE-2025-68158 (state from shared cache accepted across sessions), python-social-auth CVE-2026-115910
(OIDC nonce not bound to the browser session), authentik CVE-2026-94612 (SAML source accepts an assertion whose Recipient is
another SP). Honest IdP: local Keycloak 26.4.0 (OIDC and SAML).

Method: read-only. Repository metadata from the GitHub REST API (`pushed_at`, licence), READMEs and source files read on
GitHub, project pages and papers read on the web, 2026-12-09/10. Nothing was cloned, installed or run. "Not found" lists
where we looked. "Runnable" means the tool, as published, can be pointed at our local Client + Keycloak set-up and return a
verdict on the case; a manual proxy with which a human could reproduce an attack by hand does not count as detection.

## Table

| Tool | (1) Code / release, licence, last activity | (2) What it tests | (3) Protocols; provider-bound? | (4) Local Client + local Keycloak? Mode | (5) Paid / proprietary needs | (6) Verdict |
|---|---|---|---|---|---|---|
| PrOfESSOS (RUB-NDS) | https://github.com/RUB-NDS/PrOfESSOS, Apache-2.0 (README), last push 2023-01-08, last commit 2021-05-27; Java EE + `docker/` compose | RPs (and OPs: `testplan/rp_test.xml`, `op_test.xml`) | OIDC only; generic | Active: PrOfESSOS *is* the IdP (attacker OP + honest OP). The Client must be configured to log in at PrOfESSOS, not at Keycloak, and serve a `.professos` file. RP plan has CSRF 1-3 (invalid state; state from another browser session), Replay 5-6 (constant/absent nonce) | None | Runnable only on some: the three state cases (fastapi-sso, better-auth, Authlib) if each Client is re-registered with PrOfESSOS as its OP instead of Keycloak; the python-social-auth case is not covered (its nonce tests send a constant or no nonce, not a valid nonce from another session); no SAML |
| OAuthTester (Yang et al., AsiaCCS 2016) | Not found: GitHub search, CUHK MobiTeC SSO page (https://mobitec.ie.cuhk.edu.hk/sso) links only S3KVetter and MoSSOT code, ACM page | IdPs and RPs of OAuth deployments (4 IdPs, 500 sites) | OAuth 2.0 | - | - | Not runnable (no code) |
| OAuch (Philippaerts et al.) | https://github.com/DistriNet/OAuch, MIT, last push 2026-06-13; .NET, Docker | Authorization servers / OPs only (README: "analyzer for OAuth 2.0 authorization server implementations") | OAuth 2.0, OIDC; generic | Could test Keycloak, not the Client | None | Not runnable on our cases (tests the IdP side; all five flaws are in the Client) |
| OpenID Foundation Conformance Suite | https://gitlab.com/openid/conformance-suite (mirror https://github.com/openid-certification/conformance-suite), last push 2026-12-09 | OPs and RPs; RP plans in `.../openid/client/` (e.g. `OIDCCClientTestNonceInvalid`, `OIDCCClientTestInvalidIssuerInIdToken`) | OIDC/FAPI; generic | Active, plays the OP (replaces Keycloak). No login-time state test exists in the client plans (only RP-initiated logout state tests) | None | Confirmed already run (release 5.3.5, 14 Client tests, four OIDC libraries, `../msc-drawer-conformance-clients`): same verdict on affected and fixed releases; no state test, no session-binding nonce test, no SAML |
| SSOScan (Zhou & Evans 2014) | https://www.github.com/Treeeater/vulCheckerFirefox (linked from http://ssoscan.org), no licence, last push 2015-01-14; Firefox-based | RPs (websites) | Facebook SSO only | Active, needs Facebook login and Facebook test accounts | None | Not runnable (Facebook-bound, 2015 Firefox code) |
| MoScan (Wei et al., ISSTA 2021) | https://github.com/baigd/moscan, UPL-1.0, last push 2021-07-13; mitmproxy + Selenium | RPs (websites) | OAuth 2.0; IdP host hard-coded in `scripts/main.py` (`IdP = "api.twitter.com"`, Facebook alternative) | Active proxy with two browsers: captures `state` in one, substitutes it in the other. Could be pointed at Keycloak by editing the IdP host and RP checker | None | Runnable only on some, after code edits: the three state cases (state substitution across browsers); no nonce or SAML |
| S3KVetter (Yang et al., USENIX Sec 2018) | https://github.com/cuhk-mobitec/S3KVetter, Apache-2.0, last push 2022-07-07; PyExZ3 + CVC4 | SDK source code (white-box concolic execution) | OAuth/OIDC SDKs in Python; properties written by hand in SMT-Lib | Neither: no login is run; needs a hand-written symbolic harness and properties per SDK | None | Not runnable as published (would need a new harness and properties per library; better-auth is TypeScript; no SAML) |
| Sudhodanan et al. 2017 (Auth-CSRF, "CSRF-checker" OWASP ZAP extension) | Not found: GitHub search ("CSRF-checker", author), BApp store, ZAP add-on list (https://github.com/zaproxy/zap-extensions/tree/main/addOns) | RPs, login/auth CSRF | Generic web authentication | - | - | Not runnable (extension not published) |
| Benolli et al. 2021 (OAuth CSRF crawler, DIMVA) | Not found: GitHub search, DIMVA/Springer page, search on title + code | RPs in the wild | OAuth 2.0 (major providers) | - | - | Not runnable (no code) |
| SSO-MONITOR (RUB-NDS) | https://github.com/RUB-NDS/SSO-Monitor, MIT, last push 2026-06-23; Docker | Websites: login-page and SSO-button detection, landscape/privacy analyses (`worker/modules/analyzers/`) | IdPs listed in `worker/config/idp_rules.py`: Apple, Facebook, Google, Microsoft, LinkedIn, Baidu, GitHub, QQ, Sina Weibo, WeChat | Crawls public sites; no custom IdP such as Keycloak, no state/nonce/Recipient check | None | Not runnable on our cases (measures landscape for public IdPs; no Client-side verdicts) |
| OAuthGuard (Li et al. 2019) | https://github.com/oauthguard/OAuthGuard, GPL-3.0, last push 2019-10-08; Chrome extension (Manifest V2) | RPs, from the user's browser | Google OAuth/OIDC only (`googleOAuth2RegsObject` in `scripts/background.js`) | Passive in browser; CSRF heuristic based on Referer domains | None | Not runnable (Google-bound; MV2 extension) |
| DISTINCT (Jannett et al., CCS 2022) | https://github.com/RUB-NDS/DISTINCT, Apache-2.0, last push 2026-10-07; Docker + bundled Chromium | In-browser communication (postMessage, channels) of dual-window SSO | SSO with optional Google/Facebook/Apple accounts | Passive in-browser tracing; could record a local login, but it analyses in-browser messages, not redirect parameters or server-side checks | None | Not runnable on our cases (records, but has no state/nonce/Recipient verdicts) |
| EsPReSSO (RUB-NDS Burp extension) | https://github.com/RUB-NDS/BurpSSOExtension, licence NOASSERTION, last push 2021-04-26, release v3.3.1 (2019-06-24) | Highlights, decodes and edits SSO messages; SAML attack helpers (WS-Attacker, DTD-Attacker, XML-Encryption-Attacker) | SAML, OAuth, OIDC, OpenID, BrowserID, Facebook Connect, Microsoft Account | Manual proxy aid; no automated Client verdict | Burp Suite (edition not stated on the page) | Not runnable as a detector (manual aid; a human could replay messages by hand) |
| PESD Exporter (Doyensec) | https://github.com/doyensec/PESD-Exporter-Extension, Apache-2.0, last push 2025-01-30 | Sequence diagrams from Burp proxy history; OAuth2/OIDC and SAML templates add flags | OAuth2, OIDC, SAML; generic | Passive (proxy history) | Burp Suite | Not runnable as a detector (diagrams and flags, no verdicts on the five checks) |
| WPSE (Calzavara et al., USENIX Sec 2018) | Not found: paper (arXiv 1806.09111) says a Chrome extension is "available online" at https://sites.google.com/site/wpseproject/ (page did not render for us); no repository found on GitHub (secgroup org search) | Browser-side monitor enforcing protocol specs | OAuth 2.0, SAML; examples with Google/Facebook | Would be passive/enforcing in the browser | - | Not runnable (no code found) |
| Bulwark (Veronese et al., ESORICS 2020) | Generator not public: arXiv 2101.06043 says "currently proprietary software at SAP ... available upon request". Case studies and generated monitors: https://github.com/secgroup/bulwark-experiments (no licence, last push 2020-10-29) | Generates monitors (service worker / proxy) from ProVerif models | OAuth 2.0, PayPal | Monitors exist only for the authors' case studies | Generator proprietary (SAP) | Not runnable (generator unavailable) |
| AGLFuzz (Zhao et al., C&S 2025) | Not found: GitHub search ("aglfuzz"), ScienceDirect (403) / ACM pages; abstract says modules for TLS 1.3 and IPsec | Protocol implementations | TLS 1.3, IPsec; no OAuth/OIDC/SAML | - | - | Not runnable (no code; different protocols) |
| PORTA (Zhou et al., CCS 2026) | https://github.com/dlgroupuoft/PORTA, MIT, single commit 2026-09-17 ("PORTA artifact") | Identity brokers: Vault, Keycloak, Dex, Casdoor, Authentik, Zitadel, Logto (pinned in `fuzzer/docker/platform-images.yml`) | OIDC/JWT (`oidc_jwt`) and SAML; brokers only | Active: a mock IdP (`valence/mock-idp`) signs forged JWTs/SAMLResponses and posts them to the broker's endpoints (authentik: `/source/saml/{slug}/acs/`), configured through the broker's admin API (profile `src/profiles/authentik.json`). Not Keycloak as IdP; no browser | OpenAI API key for anything except replay of saved sequences (see below) | Runnable only on some, in principle: authentik only, after changes; not on library Clients |
| OWASP ZAP | https://www.zaproxy.org/, add-ons https://github.com/zaproxy/zap-extensions (Apache-2.0) | Passive and active web scanner | Add-ons touching SSO: `saml` ("Detect, Show, Edit, Fuzz SAML requests"), `authhelper` (authentication set-up, beta); no OAuth/OIDC security check found in the add-on list | Passive proxy | None | Already run (`../msc-drawer-zap-baseline-2.17.1`, passive rules of 2.17.1): no OAuth/OIDC-specific rule; not runnable as a detector of the five |
| OAUTHScan (Burp extension) | https://github.com/PortSwigger/oauth-scan, GPL-3.0, last push 2024-12-03, v1.2 | Requests seen by Burp Scanner | OAuth 2.0, OIDC; generic | Passive and active scan checks. State/nonce checks look at the authorization request (missing, weak, duplicate value, `src/burp/BurpExtender.java`), not at whether the Client rejects a wrong state at the callback | Burp Scanner, i.e. Burp Suite Professional | Not runnable on our cases (needs Burp Pro; its state/nonce checks are not the five properties) |
| SAML Raider (Burp extension) | https://github.com/CompassSecurity/SAMLRaider, MIT, v2.5.2 (2026-02-24) | SPs, manually: edit, re-sign, strip signature, XSW, XXE | SAML | Manual proxy aid | Burp Suite | Not runnable as a detector (manual; a tester could hand-replay an assertion meant for another SP to authentik, but the tool gives no verdict) |
| jwt_tool | https://github.com/ticarpi/jwt_tool, GPL-3.0, last push 2025-05-01 | Services that consume JWTs (tamper, crack, alg confusion) | JWT | Active against an endpoint that accepts a JWT; in the code flow the ID Token reaches the Client server-to-server, out of its reach | None | Not runnable on our cases |

## PORTA in detail

- **What it needs** (`fuzzer/README.md`, `fuzzer/REPRODUCE.md`, `fuzzer/src/llm/client.py`, `fuzzer/src/config.py`):
  Python venv (`requirements.txt`, `python-ldap` needs `libldap-dev libsasl2-dev`), Docker, the local image
  `valence/mock-idp:latest` built from `docker/mock-idp`, and the broker containers of `docker/platform-images.yml`.
  *Replay* of the saved `sequences.json` needs no LLM and no key. *Generating* a profile or new sequences (any new
  target or new version) needs a direct **OpenAI** key: `export OPENAI_API_KEY=...`, `unset OPENAI_BASE_URL`, model in
  `PORTA_LLM_MODEL` / `--llm-model`; the code default is **`gpt-5.2`** (`LLMClient(model="gpt-5.2")`,
  `VALENCE_LLM_MODEL` default). The LLM-judge ablation configurations need the key even for replay. Profile extraction
  makes three LLM calls over the documentation corpus; a campaign generates `--sequences-per-invariant` (default 6, 10
  in the README example) sequences per invariant (I1-I5). The repository gives no cost or token figures.
- **Adapters / platforms**: only Vault has a code adapter (`src/adapters/vault_adapter.py`); the other six brokers,
  authentik included, are driven by a JSON profile and "profile-based HTTP login" (`campaign_runner.py`:
  `elif platform == "authentik": # No adapter`). Pinned versions: Vault 1.21.4, Keycloak 26.5.6, Dex v2.45.1, Casdoor
  2.362.0, Logto 1.37.1, **authentik 2026.2.1**, Zitadel v4.13.0. The Recall benchmark covers 9 Keycloak and 2 Vault CVEs,
  none of authentik.
- **authentik 2026.8.1 (affected release of CVE-2026-94612)**: possible only with changes. The image tag must be edited
  in `platform-images.yml` (base URL can be overridden with `VALENCE_BASE_URL`); since saved sequences were generated for
  2026.2.1, a new campaign needs the OpenAI key. The authentik SAML profile targets the right component (SAML *source*,
  ACS `/source/saml/{slug}/acs/`, i.e. authentik as SP/broker). But PORTA always sets `Recipient` and `Destination` to the
  ACS of the target itself (`saml_factory.py` `_build_assertion`: `Recipient = destination`; `sequence_executor.py`
  `_build_saml_via_factory`); its only addressing mutation overrides `Audience` (`params["audience"]`/`sp_entity_id`).
  No operation produces an assertion addressed to another SP, and the signer is the mock IdP, not Keycloak. Whether an
  LLM-generated sequence would reach the CVE is therefore not supported by the code we read; detecting it would need a
  new mutation (wrong `Recipient`) or a hand-written sequence.
- **Library Clients**: not supported. Targets are brokers with an admin API to set up sources/providers; there is no
  browser and no notion of a library Client (fastapi-sso, better-auth, Authlib, python-social-auth). The OIDC side tests
  JWT login/token endpoints of the broker, not `state`/`nonce` handling of a Client's redirect callback.

## Lists

**Runnable on all five**: none.

**Runnable on some**
- PrOfESSOS: the three state cases (fastapi-sso, better-auth, Authlib), only by making PrOfESSOS the OP of each Client
  instead of Keycloak; OIDC only.
- MoScan: the three state cases after editing the hard-coded IdP host (Twitter/Facebook) to Keycloak; no nonce, no SAML.
- PORTA: in principle authentik only, after changing the image to 2026.8.1, regenerating with an OpenAI key, and adding
  a wrong-`Recipient` mutation that the published code does not have.

**Not runnable**
- OAuthTester, Sudhodanan et al. (CSRF-checker), Benolli et al., WPSE, AGLFuzz: code not found (AGLFuzz is also TLS/IPsec).
- Bulwark: generator proprietary (SAP).
- SSOScan (Facebook), OAuthGuard (Google, MV2), SSO-MONITOR (public IdPs, landscape only): bound to public providers.
- OAuch: tests authorization servers, not Clients.
- OpenID Conformance Suite: already run; no login state test and no session-bound nonce test, no SAML.
- S3KVetter: white-box, needs a new symbolic harness and properties per library.
- DISTINCT, PESD Exporter, OWASP ZAP (already run): observe/record, but have no verdict on these checks.
- EsPReSSO, SAML Raider: manual Burp aids; OAUTHScan needs Burp Pro and checks the request, not the callback; jwt_tool
  targets JWT-consuming APIs.
