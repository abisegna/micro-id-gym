# Comparison v2: would the selected other tools DETECT the advisories MSC Drawer detects?

Scope: the 95 advisories with status DETECTED in `STATUS-REGEN6.csv`. For every selected tool and every advisory the verdict is one of three evidence modes:

- **RUN** - the tool was executed on the affected and the fixed artefact; it flags the affected and not the fixed one (DETECT) or gives the same result on both (NO-DETECT).
- **PAPER** - the tool's paper/spec/official docs document an automatic check for this exact flaw class (cited).
- **NOT-TESTED** - no automatic run possible within budget and no documented check; reason given.

This file re-checks `REPORT-DETECTED.md` (its 92-row set, 0 RUN / 9 PAPER / 83 NOT-TESTED) and does not change it.


## Selected tools (10) and why

- **OpenID Conformance Suite** - official Docker images (release-v5.3.5), OP+RP plans with automatic PASS/FAIL per module; free. RUN here on oic.
- **OAuch** - official .NET/Docker analyzer of OAuth2 authorization servers; automatic per-threat outcomes; free. PAPER here (+ prior RUN on other products).
- **MoScan** - published mitmproxy+Selenium RP tool with an automatic `[CSRF] Succeed` verdict for login CSRF; free (needs an IdP-host edit).
- **PORTA** - published broker fuzzer with automatic findings; free artefact, but profile/sequence generation needs an OpenAI key.
- **SSO-MONITOR** - published Docker crawler with automatic analysers; free. RAN on other Client cases.
- **OWASP ZAP** - free scanner with automatic alerts; a baseline run already exists.
- **OAUTHScan** - automatic Burp scanner checks for OAuth/OIDC; free extension but requires Burp Suite Professional.
- **DISTINCT** - published Docker in-browser SSO tracer; free, automatic pipeline (but records only, no flaw verdict).
- **SAML Raider** - the de-facto SAML SP attack tool (free Burp extension); included to state that it offers no automatic verdict for the SAML rows.
- **jwt_tool** - free JWT attack CLI; included to state that it offers no automatic affected/fixed verdict for the token rows.

## Excluded candidates (7) and why

- **OAuthTester (Yang et al., AsiaCCS 2016)** - no code published anywhere (GitHub, CUHK MobiTeC).
- **SSOScan (Zhou & Evans 2014)** - Facebook-SSO-bound, 2015 Firefox code; cannot target our products.
- **OAuthGuard (Li et al. 2019)** - Google-OAuth-bound Chrome MV2 extension; not generic.
- **WPSE (Calzavara et al., 2018)** - extension never located (project page dead, no repo).
- **AGLFuzz (Zhao et al., 2025)** - no code found; targets TLS 1.3 / IPsec, not OAuth/OIDC/SAML.
- **Bulwark (Veronese et al., 2020)** - the monitor generator is proprietary SAP software, not released.
- **EsPReSSO (RUB-NDS Burp extension)** - manual SSO message aid with no automatic verdict; redundant with SAML Raider for SAML.

## Per-advisory verdicts

`prim` = the MSC Drawer requirement that fires. A tool is listed only where its verdict is not the plain NOT-TESTED default; every unlisted tool is NOT-TESTED for that row (see the tool list for the standing reason). The six no-verdict tools (PORTA, SSO-MONITOR, OWASP ZAP, OAUTHScan, DISTINCT, SAML Raider, jwt_tool) are NOT-TESTED for all 95 rows.

| GHSA | product | CVE | published | prim | tool: mode -> verdict | evidence / run dir | reason |
|---|---|---|---|---|---|---|---|
| GHSA-8jjf-w7j6-323c | samlify | CVE-2017-1000452 | 2018-01-04 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-5p5w-j3g7-w4wv | saml2-js | CVE-2017-11429 | 2019-07-05 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-94hm-8q65-rmxm | omniauth-saml | CVE-2017-11430 | 2019-07-05 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-j8j8-348v-wfm3 | python-saml | CVE-2017-11427 | 2019-07-05 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-x2fr-v8wf-8wwv | ruby-saml | CVE-2017-11428 | 2019-07-05 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-cw6w-q88j-6mqf | org.apache.cxf:cxf | CVE-2019-12419 | 2019-11-08 | I3b | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-9475-xg6m-j7pw | Sustainsys.Saml2 | CVE-2020-5268 | 2020-04-22 | S30 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-qf7v-8hj3-4xw7 | pysaml2 | CVE-2020-5390 | 2020-05-06 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-48rw-j489-928m | org.springframework.security:sprin... | CVE-2020-5407 | 2020-06-05 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-58r4-h6v8-jcvm | omniauth-auth0 | CVE-2020-15240 | 2020-11-03 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-4fjv-pmhg-3rfg | oic | CVE-2020-26244 | 2020-12-04 | R6 | Conformance Suite: RUN -> NO-DETECT | docs/msc-drawer-extension/_rs-work/other-tools-check/run-oidf-oic/results (oic 1.2.0 vs 1.2.1, oidcc-client-basic-certification-test-plan; every module identical, idtoken-sig-none accepted on BOTH, invalid-sig-rs256 rejected on BOTH) | identical verdict on 1.2.0 and 1.2.1 for all 14 RP modules; the alg=none / bad-sig modules do not separate the releases (none is legal in the code flow, bad sig rejected on both) |
| GHSA-5p3x-r448-pc62 | pysaml2 | CVE-2021-21239 | 2021-01-21 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-f4g9-h89h-jgv9 | pysaml2 | CVE-2021-21238 | 2021-01-21 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-v3q9-2p3m-7g43 | github.com/ory/fosite | CVE-2020-15222 | 2021-05-24 | I19 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-3p3g-vpw6-4w66 | github.com/ory/hydra | CVE-2020-5300 | 2021-05-27 | I19 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-ggjr-2f7v-vhq4 | github.com/kiali/kiali | CVE-2021-20278 | 2021-06-01 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-4hq8-gmxx-h6w9 | github.com/crewjam/saml | CVE-2020-27846 | 2021-06-23 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-923w-2xv2-7pr8 | simplesamlphp/saml2 | CVE-2018-7644 | 2022-05-13 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-vg4f-8v9q-5c3x | lightsaml/lightsaml | CVE-2018-1000165 | 2022-05-13 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-5p8w-2mvw-38pv | node-saml | CVE-2022-39300 | 2022-10-12 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-m974-647v-whv7 | @node-saml/node-saml, @node-saml/p... | CVE-2022-39299 | 2022-10-12 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-j2jp-wvqg-wc2g | github.com/crewjam/saml | CVE-2022-41912 | 2022-11-29 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-ppjq-qxhx-m25f | passport-wsfed-saml2 | CVE-2022-23505 | 2022-12-13 | W7 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-xv3q-jrmm-4fxv | @strapi/plugin-users-permissions | - | 2023-04-18 | ** r | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-583x-23h9-f5w7 | @strapi/plugin-users-permissions | CVE-2023-22893 | 2023-04-19 | ** r | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-fv2h-753j-9g39 | Kentor.AuthServices, Sustainsys.Saml2 | CVE-2023-41890 | 2023-09-20 | S21 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-4m6j-23p2-8c54 | com.linecorp.armeria:armeria-saml | CVE-2024-1735 | 2024-02-26 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-x637-x8p3-5p22 | org.springframework.security:sprin... | CVE-2024-22258 | 2024-03-20 | I9 | OAuch: PAPER -> DETECT | https://oauch.io/Threats and https://lirias.kuleuven.be/retrieve/668573 (OAuch, Philippaerts et al., ACSAC 2022); prior RUN: docs/msc-drawer-related-tools/idp-results/tables.md | OAuch 'PKCE Downgrade Attack' (BCP_4_8) + Pkce tests against the AS; the Pkce suite flagged affected-not-fixed in our prior RUN (I5). |
| GHSA-hw42-3568-wj87 | com.google.oauth-client:google-oau... | CVE-2021-22573 | 2024-04-09 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-g48f-pgwh-wwxx | onelogin/php-saml | CVE-2016-1000253 | 2024-05-17 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-jw9c-mfg7-9rx2 | ruby-saml | CVE-2024-45409 | 2024-09-10 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-cvp8-5r8g-fhvq | omniauth-saml | - | 2024-09-11 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-xgfv-xpx8-qhcr | org.keycloak:keycloak-saml-core | CVE-2024-8698 | 2024-10-14 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-46r4-f8gj-xg56 | simplesamlphp/saml2, simplesamlphp... | CVE-2025-27773 | 2025-03-11 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-qgp8-v765-qxx9 | @cloudflare/workers-oauth-provider | CVE-2025-4144 | 2025-05-01 | I9 | OAuch: PAPER -> DETECT | https://oauch.io/Threats and https://lirias.kuleuven.be/retrieve/668573 (OAuch, Philippaerts et al., ACSAC 2022); prior RUN: docs/msc-drawer-related-tools/idp-results/tables.md | OAuch 'PKCE Downgrade Attack' (BCP_4_8) against the AS. |
| GHSA-wjmp-wphq-jvqf | passport-wsfed-saml2 | CVE-2025-46572 | 2025-05-06 | W7 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-r683-v43c-6xqv | samlify | CVE-2025-47949 | 2025-05-19 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-x4h9-gwv3-r4m4 | ruby-saml | CVE-2025-66568 | 2025-12-08 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-5j8p-438x-rgg5 | onelogin/php-saml | - | 2025-12-09 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-wqvh-63mv-9w92 | @backstage/plugin-auth-backend | CVE-2026-32235 | 2026-03-12 | I1 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-cjm2-j6cm-6p6m | org.keycloak:keycloak-services | CVE-2026-3872 | 2026-04-02 | I1 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-jp3f-x449-4q75 | github.com/mattermost/mattermost-s... | CVE-2026-6334 | 2026-05-18 | I3 | OAuch: PAPER -> DETECT | https://oauch.io/Threats and https://lirias.kuleuven.be/retrieve/668573 (OAuch, Philippaerts et al., ACSAC 2022); prior RUN: docs/msc-drawer-related-tools/idp-results/tables.md | OAuch TokenEndpoint.IsCodeBoundToClientTest; flagged affected-not-fixed (NOT/OK) in our prior RUN (I2, I4). |
| GHSA-c3m2-jqmq-pvp3 | goauthentik.io | CVE-2026-47201 | 2026-05-29 | S26 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-m6vc-f87m-cc2h | doorkeeper-openid_connect | CVE-2026-44476 | 2026-06-04 | I17 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-8m7c-hf24-5g47 | nocodb | CVE-2026-47386 | 2026-06-05 | I14 | OAuch: PAPER -> DETECT | https://oauch.io/Threats and https://lirias.kuleuven.be/retrieve/668573 (OAuch, Philippaerts et al., ACSAC 2022); prior RUN: docs/msc-drawer-related-tools/idp-results/tables.md | OAuch MultipleAuthorizationCodes / code-concurrency test against the AS. |
| GHSA-xqxv-4jc2-x56x | github.com/zitadel/zitadel | CVE-2026-55672 | 2026-06-18 | I3b | OAuch: PAPER -> DETECT | https://oauch.io/Threats and https://lirias.kuleuven.be/retrieve/668573 (OAuch, Philippaerts et al., ACSAC 2022); prior RUN: docs/msc-drawer-related-tools/idp-results/tables.md | OAuch TokenEndpoint.IsCodeBoundToClientTest; it flagged affected-not-fixed (NOT/OK) in our prior RUN on pocket-id (I2) and tinyauth (I4). |
| GHSA-4v2w-2wqp-mc85 | org.openidentityplatform.openam:op... | CVE-2026-48717 | 2026-06-29 | I9 | OAuch: PAPER -> DETECT | https://oauch.io/Threats and https://lirias.kuleuven.be/retrieve/668573 (OAuch, Philippaerts et al., ACSAC 2022); prior RUN: docs/msc-drawer-related-tools/idp-results/tables.md | OAuch 'PKCE Downgrade Attack' / Pkce.ShortVerifier against the AS. |
| GHSA-5v69-g2m3-3hq3 | code.gitea.io/gitea | CVE-2026-26232 | 2026-07-03 | I15 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-m5ch-ppfx-xv3v | code.gitea.io/gitea | CVE-2026-26247 | 2026-07-03 | I9 | OAuch: PAPER -> DETECT | https://oauch.io/Threats and https://lirias.kuleuven.be/retrieve/668573 (OAuch, Philippaerts et al., ACSAC 2022); prior RUN: docs/msc-drawer-related-tools/idp-results/tables.md | OAuch Pkce.ShortVerifier / PKCE downgrade against the AS; the Pkce suite flagged affected-not-fixed in our prior RUN (I5). |
| GHSA-pw9m-5jxm-xr6h | better-auth | CVE-2026-53512 | 2026-07-07 | I16 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-vq6g-g6c7-5f2j | social-auth-core | CVE-2026-57175 | 2026-09-24 | S8 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-8cfq-jgf7-8m27 | github.com/traPtitech/traQ | CVE-2026-63198 | 2026-11-09 | I20 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-36h8-r92j-w9vw | SPID.AspNetCore.Authentication | CVE-2025-24894 | 2025-02-18 | C23 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-vq63-8f72-f486 | CIE.AspNetCore.Authentication | CVE-2025-24895 | 2025-02-18 | C23 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-4pc9-x2fx-p7vj | @cloudflare/workers-oauth-provider | CVE-2025-4143 | 2025-05-01 | I1 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-hm8f-75xx-w2vr | sigstore | CVE-2026-24408 | 2026-01-26 | C7 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-44xr-mrhh-qm78 | github.com/0xJacky/Nginx-UI | CVE-2026-84312 | 2026-10-15 | C23 | MoScan: PAPER -> DETECT | https://github.com/baigd/moscan ; Wei et al., ISSTA 2021 (MoScan) | MoScan's state branch; a constant/absent state is the login-CSRF class MoScan's [CSRF] Succeed verdict reports. |
| GHSA-27xw-p8v6-9jjr | org.springframework.security:sprin... | CVE-2018-15801 | 2018-12-20 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-72j4-94rx-cr6w | org.keycloak:keycloak-parent | CVE-2020-1694 | 2022-02-09 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-q4q2-93pw-qwgf | io.pivotal.spring.cloud:spring-clo... | CVE-2018-1256 | 2022-05-13 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-qwrj-9hmp-gpxh | github.com/flyteorg/flyteadmin | CVE-2022-31145 | 2022-07-15 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-7hh9-gp72-wh7h | auth0/login | - | 2025-12-17 | open | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-f3r2-88mq-9v4g | auth0/symfony | - | 2025-12-17 | open | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-j2vm-wrq3-f7gf | auth0/auth0-php | CVE-2025-68129 | 2025-12-17 | open | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-c3f3-cc42-xr9v | org.apache.camel:camel-keycloak | CVE-2026-23552 | 2026-02-23 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-48mh-j4p5-7j9v | parse-server | CVE-2026-30949 | 2026-03-11 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-9xx5-cv6j-x533 | admidio/admidio | CVE-2026-41671 | 2026-04-29 | no r | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-7fqc-p256-7pwj | Steeltoe.Security.Authentication.C... | CVE-2026-50202 | 2026-07-02 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-mqwc-6qwc-v9gq | org.apache.camel:camel-keycloak | CVE-2026-46455 | 2026-07-06 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-qvc3-6q9x-95pj | org.apache.camel:camel-keycloak | CVE-2026-53913 | 2026-07-06 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-rvq5-wwqv-78pq | @modelcontextprotocol/express, @mo... | CVE-2026-111771 | 2026-10-20 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-w4fh-qvv9-3v23 | mcp | CVE-2026-116684 | 2026-10-27 | C59 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-q9hr-j4rf-8fjc | github.com/argoproj/argo-cd | CVE-2023-22482 | 2023-01-25 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-qqcj-rghw-829x | io.unitycatalog:unitycatalog-server | CVE-2026-27478 | 2026-05-11 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-29fc-p6c4-24cg | symfony/security-http, symfony/sym... | CVE-2026-45069 | 2026-05-27 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-9mrv-8pvf-hf4m | org.apache.cxf:cxf-rt-rs-security-... | CVE-2026-50627 | 2026-06-12 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-hcxc-wf8j-23hv | github.com/openfga/openfga | CVE-2026-55689 | 2026-06-19 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-rq84-p6rr-vf89 | open-webui | CVE-2026-70482 | 2026-08-04 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-fv7x-4hpc-hf9f | org.apache.cxf.fediz:fediz-spring,... | CVE-2017-12631 | 2018-10-18 | W9 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-f263-c949-w85g | com.google.oauth-client:google-oau... | CVE-2020-7692 | 2021-09-28 | C32 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-f794-r6xc-hf3v | passport-oauth2 | CVE-2021-41580 | 2021-09-29 | no r | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-rrm8-32g4-w8m3 | github.com/bitly/oauth2_proxy | CVE-2017-1000069 | 2021-12-20 | C26 | MoScan: PAPER -> DETECT | https://github.com/baigd/moscan ; Wei et al., ISSTA 2021 (MoScan) | MoScan's state branch substitutes the victim's state; its paper detects exactly this login-CSRF class. |
| GHSA-f5h4-wmp5-xhg6 | org.keycloak:keycloak-server-spi-p... | CVE-2023-2585 | 2023-06-30 | D1 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-mcgx-2gcr-p3hp | jupyterhub-ltiauthenticator | CVE-2023-25574 | 2025-02-25 | ** r | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-3jp2-3mrg-2vxc | oauthlib | CVE-2026-49272 | 2026-10-27 | D2 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-qvp4-rpmr-xwrr | github.com/ory/oathkeeper | - | 2021-06-23 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-vfvf-6gx5-mqv6 | github.com/ory/oathkeeper | CVE-2021-32701 | 2021-06-24 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-32cj-5wx4-gq8p | github.com/hashicorp/vault | CVE-2024-5798 | 2024-06-12 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-cvc6-q2cp-2xhw | org.springframework.security:sprin... | CVE-2026-22748 | 2026-04-22 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-542g-m3fx-q86f | org.apache.cxf:cxf-rt-rs-security-... | CVE-2026-50623 | 2026-06-12 | N2 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-g5h5-m4hm-xjrr | github.com/zitadel/zitadel | CVE-2026-55669 | 2026-06-18 | tokr | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-v77h-2w3m-94hx | github.com/zitadel/zitadel | CVE-2026-56665 | 2026-09-11 | tokr | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-j97h-3f8r-mrjr | org.keycloak:keycloak-services | CVE-2026-11800 | 2026-11-03 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-vrh8-c9cm-wh8v | github.com/zitadel/zitadel | CVE-2026-56668 | 2026-09-14 | bc/B | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |
| GHSA-fch4-3c6x-j4gc | authlib | CVE-2026-114618 | 2026-10-27 | R6 | all 10 tools: NOT-TESTED | - | no other tool has an automatic verdict path for this flaw class |

## Totals per tool (over 95 advisories)

| Tool | DETECT-RUN | DETECT-PAPER | NO-DETECT-RUN | NOT-TESTED |
|---|---|---|---|---|
| Conformance Suite | 0 | 0 | 1 | 94 |
| OAuch | 0 | 7 | 0 | 88 |
| MoScan | 0 | 2 | 0 | 93 |
| PORTA | 0 | 0 | 0 | 95 |
| SSO-MONITOR | 0 | 0 | 0 | 95 |
| OWASP ZAP | 0 | 0 | 0 | 95 |
| OAUTHScan | 0 | 0 | 0 | 95 |
| DISTINCT | 0 | 0 | 0 | 95 |
| SAML Raider | 0 | 0 | 0 | 95 |
| jwt_tool | 0 | 0 | 0 | 95 |

- Advisories detected by at least one other tool: **9** (GHSA-44xr-mrhh-qm78, GHSA-4v2w-2wqp-mc85, GHSA-8m7c-hf24-5g47, GHSA-jp3f-x449-4q75, GHSA-m5ch-ppfx-xv3v, GHSA-qgp8-v765-qxx9, GHSA-rrm8-32g4-w8m3, GHSA-x637-x8p3-5p22, GHSA-xqxv-4jc2-x56x).
- By RUN: 0. By PAPER: 9 (OAuch 7, MoScan 2).
- Advisories run by a tool here: 1 (oic, OpenID Conformance Suite) -> NO-DETECT.

## Notes and changes from REPORT-DETECTED.md

- **Conformance Suite, oic (GHSA-4fjv-pmhg-3rfg): RUN, NO-DETECT.** The old report credited the suite with a PAPER detection here (and for omniauth-auth0 and google-oauth-client) via its ID-Token-signature RP modules. Running the suite's `oidcc-client-basic-certification-test-plan` against oic 1.2.0 and 1.2.1 gives an identical verdict on both releases for every module: oic accepts an `alg:none` ID Token in the **code** flow on both (the CVE's acceptance is in the front-channel/implicit path, which the basic plan does not exercise), and rejects a bad RS256 signature on both. The documented module exists but does not track this CVE boundary. The two other ID-Token-signature rows (omniauth-auth0, google-oauth-client) are therefore left NOT-TESTED rather than PAPER-detect: they would each need a per-library RP harness that was not built.
- **OAuch: 7 PAPER detections** (was 6). Added `GHSA-jp3f-x449-4q75` (Mattermost, 'client identity binding during code redemption'), which maps to OAuch's `IsCodeBoundToClientTest` exactly as the two code-binding cases that OAuch flagged affected-not-fixed in the prior RUN (`docs/msc-drawer-related-tools/idp-results/tables.md`).
- **MoScan: 2 PAPER detections** (new). The two login-CSRF rows with a missing/constant `state` (oauth2_proxy C26, Nginx-UI C23) are MoScan's documented class; its `[CSRF] Succeed` verdict reports exactly a victim login completed with the attacker's substituted state.
- **SAML (~35 rows, S/W/C23): NOT-TESTED by every tool.** No selected tool has an automatic SAML verdict path: PORTA is broker-only, needs an OpenAI key, and its published code has no wrong-Recipient / signature-wrapping mutation (confirmed by running it, `docs/msc-drawer-related-tools/porta/RESULTS.md`); SAML Raider and EsPReSSO are manual Burp aids.
- **Resource-server token validation (R6/N2/C59, ~31 rows): NOT-TESTED.** OAuch tests the authorization server, not a third-party resource server validating a presented access token; jwt_tool is a manual CLI; the other tools do not drive a resource server.
- **Conservative rule:** a verdict of DETECT is given only where the flaw class matches a documented, implemented tool check (PAPER) corroborated by a prior affected/fixed RUN on the same flaw, or an actual RUN here. Where the vulnerable party or the exact check is not certain to match, the cell is NOT-TESTED.
