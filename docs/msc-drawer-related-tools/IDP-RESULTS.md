# IdP-testing tools on the 15 IdP-side cases (I1-I15)

Question: does an IdP-testing tool give a different verdict on the affected release than on the fixed release, in a test that concerns the vulnerability MSC Drawer detects? Cases and attacks: `../msc-drawer-full-coverage/PREDICTIONS-IDP.md`; MSC Drawer results: `../msc-drawer-idp/evaluation/*-results.md`. MSC Drawer detected every case below (5/5 affected attack runs, 0/5 fixed).

## Tools and method

- **OpenID Foundation conformance suite 5.3.5** (images `release-v5.3.5`, revision 246b2c1), run locally with `idp/oidf/docker-compose.yml` (project `msc-relidp-oidf`). OP test plans:
  - `oidcc-basic-certification-test-plan` (static client, discovery when the product publishes it; 35 modules);
  - `oidcc-test-plan` restricted to `oidcc-redirect-uri-query-added` (the only module that plan adds for a static code client);
  - for Authlib (I8, I15: implicit flows), `oidcc-implicit-certification-test-plan` restricted to server, ensure-registered-redirect-uri, response-type-missing and prompt-none-not-logged-in.

  Driver: `idp/oidf_idp_eval.py`. It uses the REST API, and headless Chromium visits each URL the module exposes after the product's test login. A module still waiting for the browser after the hold time is recorded as `WAITING (stopped)`. That is the normal state of a module that expects the OP to show an error page instead of redirecting.
- **OAuch** (DistriNet, commit 4f18c30, 2026-06-13). Built with the .NET 10.0.405 SDK and run natively on https://localhost:5190, with all OAuth/OIDC standards selected (138 tests; 120 for the OAuth-only NodeOAuth2). Driver: `idp/oauch_driver.py` + `idp/oauch_eval.py`.
  - A site is created per release. The popup is driven with Playwright, and the "stalled test" button is pressed when a flow sits on a non-callback page for 8 s, as a user would.
  - Outcomes come from OAuch's own export (`oauch-export.json`).
  - The pairs for I1/I2, I3, I4, I5 and I11 were run twice (`*-rep2`); the case-relevant verdicts were identical across the repetitions (I13 was run once).
- **Releases and deployments**: same releases as MSC Drawer (`idp/deployments.py`). Adaptations, each identical on both releases:
  - host `idp.localhost` so the suite container can reach the product;
  - the tools' redirect URIs added to the registered clients;
  - Authlib `AUTHLIB_INSECURE_TRANSPORT=1`;
  - Tinyauth `APPURL=https://auth.idp.localhost`;
  - better-auth: a copy of the harness server with `BASE_URL`, plus a fixed endpoint list (1.6.11 publishes no discovery);
  - Backstage: a config overlay for the allowlist, with modules pinned to the release manifests;
  - Pocket ID: consent pre-granted to both clients, as in the harness;
  - Authorizer: the rotated session cookie is copied into the browser, as the harness's cookie hook does;
  - Medplum: the app's external-login page is emulated, as in the harness.
- Comparisons: `idp/compare.py`; all pairs are in `idp-results/compare-all.txt`. Per-case verdicts of the tests closest to each flaw: `idp-results/tables.md` (`idp/make_tables.py`).
- Raw outputs:
  - OAuch: `idp-results/oauch/<Dep>-<rel>/` (export, outcomes, driver log, server log);
  - suite: `idp-results/oidf/<Dep>-<rel>/<plan>/<module>/` (info, log, driver) plus `summary.json`.
  - Superseded first runs, kept for transparency, are in `idp-results/oauch/superseded/`:
    - Authorizer without the cookie copy (no flow worked);
    - better-auth without the endpoint list;
    - Medplum before the app-page fix (no flow worked).

## Results

"Detects" = a test about the flaw fails (or reports not implemented) on the affected release and passes on the fixed one.

| Case | Product, CVE | OAuch: affected / fixed (test) | OAuch detects | Suite: affected / fixed (closest module) | Suite detects |
|---|---|---|---|---|---|
| I1 | Pocket ID, CVE-2026-28512 (`registered@attacker` redirect_uri) | RedirectUriFullyMatched OK / OK, RedirectUriPathMatched OK / OK; 0 redirect tests differ | no | ensure-registered-redirect-uri WAITING (error page) / same; 0 of 36 differ | no |
| I2 | Pocket ID, CVE-2026-28513 (code redeemed by another client) | IsCodeBoundToClient NOT IMPLEMENTED / FULLY IMPLEMENTED (both repetitions) | **yes** | codereuse FAILED / FAILED; no cross-client module; 0 differ | no |
| I3 | Pocket ID, CVE-2026-55834 (prompt=none + unregistered URI, logged out) | 0 of 138 differ (both repetitions) | no | prompt-none-not-logged-in PASSED / PASSED (uses the registered URI); only codereuse-30seconds and refresh-token differ (browser timing, unrelated) | no |
| I4 | Tinyauth, CVE-2026-32245 (code redeemed by another client) | IsCodeBoundToClient NOT IMPLEMENTED / FULLY IMPLEMENTED (both repetitions); UnrecognizedParameterAllowed differed in run 1 only (stalled flow) | **yes** | no cross-client module; codereuse PASSED / PASSED; 3 differences are browser timing (codereuse-30seconds, login-hint, max-age-10000) | no |
| I5 | @node-oauth/oauth2-server, CVE-2026-41213 (short verifier; reuse after failed exchange) | Pkce.ShortVerifier NOT IMPLEMENTED / FULLY IMPLEMENTED (both repetitions); PlainPkce also changes (5.3.0 drops `plain`) | **yes** (short verifier part) | n.a.: OAuth-only AS, no ID token; oidcc-server, valid-pkce and codereuse are all INTERRUPTED on both (no id_token) | n.a. |
| I6 | Admidio, CVE-2026-41669 (SAML) | n.a.: OAuch tests OAuth 2.0/OIDC only | n.a. | n.a.: OIDC/FAPI plans only | n.a. |
| I7 | Admidio, CVE-2026-41670 (SAML) | n.a. (as I6) | n.a. | n.a. | n.a. |
| I8 | Authlib, CVE-2026-44681 (implicit without openid + unregistered URI) | 0 of 138 differ | no | 0 of 43 differ, apart from codereuse-30seconds (timing); ensure-registered-redirect-uri WAITING / WAITING (basic and implicit) | no |
| I9 | Authlib, CVE-2026-41479 (unsupported response_type + unregistered URI) | 0 differ | no | 0 of 43 differ | no |
| I10 | Spring AS, CVE-2026-41008 (invalid request_uri + unregistered URI) | 0 differ | no | 0 of 36 differ | no |
| I11 | @better-auth/oauth-provider, GHSA-p2fr-6hmx-4528 (resource not requested at authorization) | 3 differ, none about `resource` (Cache-Control and Pragma on the token response, token revoked after code reuse); same in both repetitions | no | 6 differ, all INTERRUPTED/WAITING vs SKIPPED/PASSED from scope/flow handling; no RFC 8707 module | no |
| I12 | Authorizer, CVE-2026-54072 (unregistered URI, logged-in browser) | 0 differ; RedirectUriFullyMatched and PathMatched OK / OK | no | 0 differ; most modules INTERRUPTED on both (Authorizer requires PKCE, which the oidcc plans do not send) | no |
| I13 | Backstage auth backend, CVE-2026-73563 (allowlist glob across URL components) | 2 differ, both client-secret entropy (125 vs 139 bits of the generated secret) | no | 0 of 36 differ | no |
| I14 | Medplum, CVE-2026-53728 (prefix-matched URI via forged external-login state) | 0 differ; /oauth2/authorize rejects `Callback/Wrong` and `?extra` on both | no | 0 of 36 differ | no |
| I15 | Authlib, CVE-2026-114619 (id_token for a client registered without openid) | 0 differ | no | 0 of 43 differ, apart from unsigned-request-object (WAITING / FAILED, browser timing) | no |

Summary:

- **OAuch detects I2, I4 and I5** (the short-verifier part).
- **The conformance suite detects none.**
- I6/I7 are n.a. for both tools, and I5 is n.a. for the suite.

## Why the other tests do not reach the vulnerable condition

- **Redirect-URI checks (I1, I3, I8, I9, I10, I12, I13, I14).**
  - Both tools vary the registered URI only within its own origin:
    - suite: registered callback plus a random path, or plus a query parameter;
    - OAuch: `/Callback/Wrong`, `?extra=oauch`.
  - Every release, affected or fixed, rejects these variants.
  - Neither tool sends the forms the CVEs need: the `user@host` authority (I1); the unregistered URI combined with prompt=none in a logged-out browser (I3), with an implicit request without openid (I8), with an unsupported response_type (I9), or with an invalid request_uri (I10); a foreign origin with a logged-in session (I12); a glob crossing URL components (I13); a forged external-login state (I14).
  - OAuch's InvalidRedirect test was Skipped on all releases. The suite's prompt-none-not-logged-in uses the registered URI.
- **I11**: neither tool sends an RFC 8707 `resource` parameter.
- **I15**: neither tool registers a client without the openid scope.
- **I5, second part** (code reuse after a failed exchange): OAuch's MultipleCodeExchanges reuses a code after a *successful* exchange. It gives OK / OK.

## Limits and incomplete items

- **Browser timing.** In the suite, some modules flip between WAITING and FINISHED across runs (codereuse-30seconds, refresh-token, login-hint, max-age-10000, unsigned-request-object). The listed differences are of this kind; none concerns a flaw above. The waiting module codereuse-30seconds was not rerun.
- **Suite coverage per product:**
  - Authorizer and Medplum require PKCE, so most oidcc modules stop at the token step on both releases.
  - Authlib's test server has no userinfo endpoint.
  - These failures are identical on both releases.
- **Not finished, stopped at the coordinator's request.** Docker Desktop hung and the disk was full. Nothing was rerun after that, and every case has both tools' results on both releases except where marked n.a.
- **Containers and images.** Docker Desktop was being restarted when this was written. My containers (`msc-relidp-*`, the suite project `msc-relidp-oidf`) and the images I pulled could not be removed at that point. They are listed for removal in the report:
  - pocket-id v2.3.0, v2.4.0, v2.8.0, v2.9.0;
  - tinyauth v5.0.2, v5.0.3;
  - authorizer 2.0.1, 2.1.0.
