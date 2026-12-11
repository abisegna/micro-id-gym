# Protocol CVEs of 2025-2026: MSC Drawer and the other tools

34 protocol-level vulnerabilities (OAuth 2.0, OpenID Connect, SAML) published in the GitHub Advisory Database between
2025-01-01 and 2026-12-09 whose affected and fixed releases can be deployed locally: the 5 used to develop the profile (rows D1-D5) and the 29 of
the systematic screening (rows 1-29). "Detects" means: the tool's
verdict on a test about the flaw differs between the affected and the fixed release (MSC Drawer: the predicted
requirement is violated in 5/5 attack runs on the affected release and in 0/5 on the fixed one).

MSC Drawer is one tool for both sides (jar `docs/msc-drawer-idp/tools/msc-logger-v3.jar`; on the Client/SP captures
it gives the same verdicts as the Client-side jar in 560/560 checks, `docs/msc-drawer-unseen/evaluation/recheck_unified.py`).

| # | CVE / advisory | Product | Protocol | Vulnerable party | MSC Drawer (requirement) | Affected / fixed | MoScan | PrOfESSOS | OIDF Suite (RP plan for Clients, OP plans for IdPs) | OAuch |
|---|---|---|---|---|---|---|---|---|---|---|
| D1 | CVE-2025-14546 | fastapi-sso | OIDC | Client | yes (C7) | 5/5 · 0/5 | yes | yes | no | n.a. |
| D2 | CVE-2025-68158 | Authlib client (login CSRF) | OIDC | Client | yes (C7, C23) | 5/5 · 0/5 | no | no | no | n.a. |
| D3 | CVE-2026-67335 | better-auth | OIDC | Client | yes (C7) | 5/5 · 0/5 | yes | yes | no | n.a. |
| D4 | CVE-2026-115910 | python-social-auth | OIDC | Client | yes (C9) | 5/5 · 0/5 | no | no | no | n.a. |
| D5 | CVE-2026-94612 | authentik | SAML | SP | yes (C8) | 5/5 · 0/5 | n.a. | n.a. | n.a. | n.a. |
| 1 | fastapi-users login CSRF | fastapi-users | OIDC | Client | yes (C26) | 5/5 · 0/5 | yes | yes | no | n.a. |
| 2 | Authlib state cache | Authlib client | OIDC | Client | yes (C7) | 5/5 · 0/5 | no | no | no | n.a. |
| 3 | GHSA-3gx8-q682-38mx | roadiz/openid | OIDC | Client | yes (C9) | 5/5 · 0/5 | yes | yes | no | n.a. |
| 4 | GHSA-5w6h-pjw6-wvc6 | Airflow (Keycloak provider) | OIDC | Client | yes (C23) | 5/5 · 0/5 | no | n.a. | n.a. | n.a. |
| 5 | GHSA-3x39-62h4-f8j6 (CVE-2025-12419) | Mattermost | OIDC | Client | yes (C7) | 5/5 · 0/5 | no | no | no | n.a. |
| 6 | GHSA-wg9x-qfgw-pxhj | Feathers | OAuth | Client | yes (C23) | 5/5 · 0/5 | no | no | n.a. | n.a. |
| 7 | GHSA-x445-f3h2-j279 | Auth.js | OIDC | Client | yes (C21) | 5/5 · 0/5 | no | no | no | n.a. |
| 8 | GHSA-c5mf-xmp2-59rc | Authlib (nonce) | OIDC | Client | yes (C9) | 5/5 · 0/5 | yes | no | no | n.a. |
| 9 | GHSA-xv7q-fvmc-jx96 | Vikunja | OIDC | Client | yes (C27) | 5/5 · 0/5 | no | yes | no | n.a. |
| 10 | GHSA-62m9-f875-rqw6 | GPUStack | SAML | SP | yes (C23) | 5/5 · 0/5 | n.a. | n.a. | n.a. | n.a. |
| 11 | GHSA-w553-pwx6-3mg9 | lightsaml | SAML | SP | yes (C23) | 5/5 · 0/5 | n.a. | n.a. | n.a. | n.a. |
| 12 | GHSA-q8r6-xj3f-wrrm | SimpleSAMLphp | SAML | SP | yes (C21) | 5/5 · 0/5 | n.a. | n.a. | n.a. | n.a. |
| 13 | GHSA-6929-8p9f-26jx | simplesamlphp/saml2 (Artifact) | SAML | SP | yes (C23) | 5/5 · 0/5 | n.a. | n.a. | n.a. | n.a. |
| 14 | GHSA-r7hw-jx6r-756g | simplesamlphp/saml2 v6 (Artifact) | SAML | SP | yes (C23) | 5/5 · 0/5 | n.a. | n.a. | n.a. | n.a. |
| 15 | CVE-2026-28512 | Pocket ID | OIDC | IdP | yes (I1) | 5/5 · 0/5 | n.a. | n.a. | no | no |
| 16 | CVE-2026-28513 | Pocket ID | OIDC | IdP | yes (I3) | 5/5 · 0/5 | n.a. | n.a. | no | yes |
| 17 | CVE-2026-55834 | Pocket ID | OIDC | IdP | yes (I1) | 5/5 · 0/5 | n.a. | n.a. | no | no |
| 18 | CVE-2026-32245 | Tinyauth | OIDC | IdP | yes (I3) | 5/5 · 0/5 | n.a. | n.a. | no | yes |
| 19 | CVE-2026-54072 | Authorizer | OIDC | IdP | yes (I1) | 5/5 · 0/5 | n.a. | n.a. | no | no |
| 20 | CVE-2026-41669 | Admidio | SAML | IdP | yes (I11) | 5/5 · 0/5 | n.a. | n.a. | n.a. | n.a. |
| 21 | CVE-2026-41670 | Admidio | SAML | IdP | yes (I1) | 5/5 · 0/5 | n.a. | n.a. | n.a. | n.a. |
| 22 | CVE-2026-44681 | Authlib server | OIDC | IdP | yes (I1) | 5/5 · 0/5 | n.a. | n.a. | no | no |
| 23 | CVE-2026-41479 | Authlib server | OAuth | IdP | yes (I1) | 5/5 · 0/5 | n.a. | n.a. | no | no |
| 24 | CVE-2026-114619 | Authlib server | OIDC | IdP | yes (I5) | 5/5 · 0/5 | n.a. | n.a. | no | no |
| 25 | CVE-2026-41008 | Spring Authorization Server | OAuth | IdP | yes (I1) | 5/5 · 0/5 | n.a. | n.a. | no | no |
| 26 | CVE-2026-41213 | node-oauth2-server | OAuth (PKCE) | IdP | yes (I7) | 5/5 · 0/5 | n.a. | n.a. | n.a. | yes |
| 27 | GHSA-p2fr-6hmx-4528 | better-auth | OAuth (RFC 8707) | IdP | yes (I13) | 5/5 · 0/5 | n.a. | n.a. | no | no |
| 28 | CVE-2026-73563 | Backstage | OAuth | IdP | yes (I1) | 5/5 · 0/5 | n.a. | n.a. | no | no |
| 29 | CVE-2026-53728 | Medplum | OAuth | IdP | yes (I1) | 5/5 · 0/5 | n.a. | n.a. | no | no |

n.a.: the tool does not test that protocol or that party. MoScan and PrOfESSOS test Clients (OIDC/OAuth); the OIDF
Suite tests OIDC Clients (RP plan) and providers (OP plans); OAuch tests OIDC/OAuth providers; none of the four tests SAML. Airflow's provider calls Keycloak's own
API, so PrOfESSOS, which must play the OpenID Provider, cannot be placed in front of it.

Totals (detected / applicable): MSC Drawer 34/34; MoScan 5/13; PrOfESSOS 5/12; OIDF Suite 0/23 (11 Clients, RP plan, 14 tests; 12 IdPs, OP plans); OAuch 3/13.
Client rows: MoScan, PrOfESSOS and OIDF Suite verdicts are measured on both releases (`docs/msc-drawer-related-tools/CLIENT-RESULTS.md`, `CLIENT-OIDF-RESULTS.md`); a PrOfESSOS step that differs between the releases counts only after it gave the same verdicts again in a rerun on both releases.

Notes:
- Requirements C26, C27 (Client side) and I1-I13 (IdP side) were written after reading the advisories (profiles v2
  and v3, `PROTOCOL.md` Amendments 5-6); Mattermost was not read before: the frozen v2 profile detects it unchanged.
- Row 14: on 6.2.4 the conforming logins also fail (Keycloak signs only the Assertion, 6.2.4 requires a signed
  Response); no requirement of the model is reported for them.
- Row 17: the redirect is performed by the Pocket ID web page in JavaScript; the harness projects it into the capture.
- Row 27: requirement I12/I13 (resource indicators) was added after reading this advisory.
- Strict profile on the Client side flags conforming logins of some Clients (no nonce sent, Basic client
  authentication); the relaxed profile flags none except Airflow 0.6.0 (no state sent at all) and Auth.js (1 run).
- D1-D5: re-check of the recorded captures with the unified jar (`docs/msc-drawer-known-cves/RESULTS-unified.md`);
  the OIDF Suite RP plan was run on D1-D4 before (same verdicts on both releases in all its tests).
- MoScan D4 (python-social-auth): its verdicts differ but are inverted (`[CSRF] Succeed` only on the fixed release, where the
  Client rejected the response; on the affected release the injection succeeded and MoScan gave no verdict): counted as no.
- PrOfESSOS row 5 (Mattermost): its verdicts on this Client are not reproducible. Of the 40 steps that differed between
  the releases, a second run on both releases changed 29 (11.0.3) and 22 (11.0.4). None of the 7 that stayed different
  reports the attack on the affected release only: they are ID Token key-confusion tests, which Mattermost does not use
  (it takes the account from UserInfo), and CSRF 2 (UNDETERMINED / PASS). Counted as no.
- OIDF Suite rows 2, 3, 8, 9: the Client rejects the suite's JWK Set, which deliberately includes unusable keys, on both
  releases, so no login completes (`CLIENT-OIDF-RESULTS.md`, note 1).
- Sources: `docs/msc-drawer-unseen/evaluation/*-results-v2.md`, `docs/msc-drawer-idp/evaluation/*-results.md`,
  `docs/msc-drawer-related-tools/` (MoScan, PrOfESSOS, `IDP-RESULTS.md`).
