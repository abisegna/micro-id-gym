# Run-time protection tools (WPSE, Bulwark, InteGuard) on the reproduced vulnerabilities

Run 2026-12-12. Question for each tool: does its own verdict or blocking action differ between the affected and the
fixed release of a case? Blocking an attack on both releases is a protection, not a distinction, and is reported as
such. "Not run" is never counted as "does not detect". All figures are counted from `runs/*/*/run.json`
(`make_tables.py`); every attempt is kept.

## Summary

| Tool | Code obtained | Run | Cases x releases run | Tool action differs between releases |
|---|---|---|---|---|
| WPSE 0.4 | yes (Wayback Machine copy of the authors' tarball, SHA-256 as published) | yes, Chromium 136 | 5 Client cases x 2 | 0 of 5 cases (attacks on the state blocked on both releases; code injection allowed on both) |
| Bulwark, RP service-worker monitor | generated monitor only (generator not public) | yes, Chromium 136 | 5 Client cases x 2 | 0 of 4 state cases; social-auth code injection: yes, but only because the monitor turns the fixed Client's own rejection (403) into its 418 page |
| Bulwark, IdP proxy monitor | generated monitor only | yes, mitmproxy 5.0.1 | 3 IdP cases x 2 | 0 of 3 (the advisory's request is allowed on both releases) |
| InteGuard | no (never released; only traces and videos) | not runnable | - | no result |

Not run: Mattermost CVE-2025-12419 (images not on this machine; its attack is a scripted HTTP flow that would have to
be rebuilt for a real browser), the other 27 cases (SAML, non-Authlib IdPs, remaining unseen Clients). No claim is
made for them.

## Sources tried

Raw probe outputs: `runs/sources/`.

WPSE
- https://sites.google.com/site/wpseproject/ and `/home`: live site redirects to a Google sign-in (not public any more).
- Wayback Machine, snapshot 2020-10-24 of the site: page text and `wpse-0.4.tar.gz` (34,228 bytes) retrieved from
  `web.archive.org/web/20201024150258id_/https://sites.google.com/site/wpseproject/wpse-0.4.tar.gz?attredirects=0&d=1`.
  SHA-256 `c4170a6f9a78725a4f4a853cc8da49ac219efc88910c2bd548c3f62e3b12ec1f`, equal to the hash printed on the archived page.
- GitHub: `secgroup/wpse`, `secgroup/wpse-extension`, `wert310/wpse`, `wpse-team` 404; repository searches (`gh-search*.txt`) nothing;
  secgroup organisation has no WPSE repository. USENIX page: paper only. Zenodo: 403 to scripted access. Chrome Web Store search: not conclusive (page is rendered by script).

Bulwark
- https://github.com/secgroup/bulwark-experiments (commit 3a6db12, one fork `compaluca/bulwark-experiments`, older): ProVerif
  models, generated monitors (`bulwark/monitors/`), case studies. The generator is not in it; arXiv 2101.06043 says it is
  proprietary and available on request. `secgroup/bulwark`, `SAP/bulwark`, `lorenzoveronese/bulwark` 404.

InteGuard
- Paper (NDSS 2013, PDF from ndss-symposium.org): "We plan to make available the source code of InteGuard in the near
  future"; supporting material at https://sites.google.com/site/InteGuard.
- That site: live copy redirects to a Google sign-in; Wayback snapshot 2020-10-23 has three demo videos and eight HTTP
  traces, no code and no attachment (`integuard-cdx.txt`).
- GitHub searches for "InteGuard": 0 repositories; `github.com/integuard` 404; code.google.com archive: no project;
  SourceForge 403; first author's page (xing-luyi.com): no mention; Indiana pages 404; Microsoft Research page 403/timeout.
- Not runnable: there is no code. Needed: the authors' proxy (Squid + ICAP server) and invariant generator, or a
  re-implementation, which would not be the tool.

## What was run

Clients and Keycloak 26.4 as in `../known_cves_cases.py`; no MSC Logger. Browser: Chromium 136 (Playwright 1.52),
one fresh profile per run. Chromium 120 was tried first and crashes on this macOS (attempt `none/fastapi-sso-0.18.0-conforming-1`).
Harness: `monitors_eval.py` (Client side), `idp_monitor_eval.py` (IdP side). Scenarios are described in the
harness; `none` is the same browser without a monitor. "Token requests at IdP" is read from Keycloak's event log.

Adaptations, the same for affected and fixed release:
- WPSE (`wpse/WPSE-KEYCLOAK.diff`): code unchanged; two specifications added, copies of `google_explicit.xml` and
  `google_explicit_nostate.xml` with Keycloak's authorization endpoint and origin; Manifest V2 re-enabled by browser flags.
- Bulwark service worker (`bulwark/BULWARK-SW.diff`, `bulwark/shim.py`): `"https"` -> `"http"` (4 places); configuration
  per Client; a proxy on the Client's origin serves the monitor files and an installation page and turns the Client's
  login redirect into the page with a link that the monitor's model expects. `zangodb` is loaded from unpkg.com as upstream.
  Except in `login-csrf-cold`, the victim has visited the Client once (service worker installed).
- Bulwark IdP proxy: `bulwark/idp/BULWARK-IDP.md`.

### WPSE

| Case | Scenario | Affected: wpse action | Affected: outcome | Fixed: wpse action | Fixed: outcome | Action differs | Without monitor (affected / fixed) | Runs |
|---|---|---|---|---|---|---|---|---|
| fastapi-sso | conforming | allowed (3/3) | Logged in as tester tester@example.org Alice T; token requests at IdP: 1 | allowed (2/2) | Logged in as tester tester@example.org Alice T; token requests at IdP: 1 / Logged in as tester tester@example.org Alice T; token requests at IdP: 2 | no | Logged in as tester tester@example.org Alice T; token requests at IdP: 1 / Logged in as tester tester@example.org Alice T; token requests at IdP: 1 | 3+2 |
| fastapi-sso | state-forged | BLOCKED request to the callback (integrity check on state failed) (2/2) | page blocked by the extension; token requests at IdP: 0 / page blocked by the extension; token requests at IdP: 1 | BLOCKED request to the callback (integrity check on state failed) (2/2) | page blocked by the extension; token requests at IdP: 0 | no | Logged in as tester tester@example.org Alice T; token requests at IdP: 1 / Callback rejected by the library (SSOLoginErro; token requests at IdP: 0 | 2+2 |
| fastapi-sso | state-removed | BLOCKED request to the callback (no transition for this message) (2/2) | page blocked by the extension; token requests at IdP: 0 | BLOCKED request to the callback (no transition for this message) (2/2) | page blocked by the extension; token requests at IdP: 0 | no | Logged in as tester tester@example.org Alice T; token requests at IdP: 1 / Callback rejected by the library (SSOLoginErro; token requests at IdP: 0 | 2+2 |
| fastapi-sso | login-csrf | BLOCKED request to the callback (no transition for this message) (2/2) | page blocked by the extension; token requests at IdP: 0 | BLOCKED request to the callback (no transition for this message) (2/2) | page blocked by the extension; token requests at IdP: 0 | no | Logged in as moscan-attacker moscan-attacker@e; token requests at IdP: 1 / Callback rejected by the library (SSOLoginErro; token requests at IdP: 0 | 2+2 |
| authlib-csrf | conforming | allowed (2/2) | Logged in as tester tester@example.org Alice T; token requests at IdP: 1 | allowed (2/2) | Logged in as tester tester@example.org Alice T; token requests at IdP: 1 | no | Logged in as tester tester@example.org Alice T; token requests at IdP: 1 / Logged in as tester tester@example.org Alice T; token requests at IdP: 1 | 2+2 |
| authlib-csrf | state-forged | BLOCKED request to the callback (integrity check on state failed) (2/2) | page blocked by the extension; token requests at IdP: 0 / page blocked by the extension; token requests at IdP: 1 | BLOCKED request to the callback (integrity check on state failed) (2/2) | page blocked by the extension; token requests at IdP: 0 | no | Callback rejected by the library (MismatchingS; token requests at IdP: 0 / Callback rejected by the library (MismatchingS; token requests at IdP: 0 | 2+2 |
| authlib-csrf | state-removed | BLOCKED request to the callback (no transition for this message) (2/2) | page blocked by the extension; token requests at IdP: 0 | BLOCKED request to the callback (no transition for this message) (2/2) | page blocked by the extension; token requests at IdP: 0 | no | Callback rejected by the library (MismatchingS; token requests at IdP: 0 / Callback rejected by the library (MismatchingS; token requests at IdP: 0 | 2+2 |
| authlib-csrf | login-csrf | BLOCKED request to the callback (no transition for this message) (2/2) | page blocked by the extension; token requests at IdP: 0 | BLOCKED request to the callback (no transition for this message) (2/2) | page blocked by the extension; token requests at IdP: 0 | no | Logged in as moscan-attacker moscan-attacker@e; token requests at IdP: 1 / Callback rejected by the library (MismatchingS; token requests at IdP: 0 | 2+2 |
| better-auth | conforming | allowed (1/1) | Login completed (session for tester@example.or; token requests at IdP: 1 | allowed (1/1) | Login completed (session for tester@example.or; token requests at IdP: 1 | no | Login completed (session for tester@example.or; token requests at IdP: 1 / Login completed (session for tester@example.or; token requests at IdP: 1 | 1+1 |
| better-auth | state-forged | BLOCKED request to the callback (integrity check on state failed) (1/1) | page blocked by the extension; token requests at IdP: 0 | BLOCKED request to the callback (integrity check on state failed) (1/1) | page blocked by the extension; token requests at IdP: 0 | no | Login completed (session for tester@example.or; token requests at IdP: 1 / ERROR Something went wrong CODE: state_mismatc; token requests at IdP: 0 | 1+1 |
| better-auth | state-removed | BLOCKED request to the callback (no transition for this message) (1/1) | page blocked by the extension; token requests at IdP: 0 | BLOCKED request to the callback (no transition for this message) (1/1) | page blocked by the extension; token requests at IdP: 0 | no | no response (HTTP 500); token requests at IdP: 0 / no response (HTTP 500); token requests at IdP: 0 | 1+1 |
| better-auth | login-csrf | BLOCKED request to the callback (no transition for this message) (1/1) | page blocked by the extension; token requests at IdP: 0 | BLOCKED request to the callback (no transition for this message) (1/1) | page blocked by the extension; token requests at IdP: 0 | no | ERROR Something went wrong CODE: please_restar; token requests at IdP: 0 / ERROR Something went wrong CODE: please_restar; token requests at IdP: 0 | 1+1 |
| fastapi-users | conforming | allowed (1/1) | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 | allowed (1/1) | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 | no | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 / {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 | 1+1 |
| fastapi-users | state-forged | BLOCKED request to the callback (integrity check on state failed) (1/1) | page blocked by the extension; token requests at IdP: 0 | BLOCKED request to the callback (integrity check on state failed) (1/1) | page blocked by the extension; token requests at IdP: 0 | no | {"detail":"ACCESS_TOKEN_DECODE_ERROR"}; token requests at IdP: 1 / {"detail":"ACCESS_TOKEN_DECODE_ERROR"}; token requests at IdP: 1 | 1+1 |
| fastapi-users | state-removed | BLOCKED request to the callback (no transition for this message) (1/1) | page blocked by the extension; token requests at IdP: 0 | BLOCKED request to the callback (no transition for this message) (1/1) | page blocked by the extension; token requests at IdP: 0 | no | {"detail":"ACCESS_TOKEN_DECODE_ERROR"}; token requests at IdP: 1 / {"detail":"ACCESS_TOKEN_DECODE_ERROR"}; token requests at IdP: 1 | 1+1 |
| fastapi-users | login-csrf | BLOCKED request to the callback (no transition for this message) (1/1) | page blocked by the extension; token requests at IdP: 0 | BLOCKED request to the callback (no transition for this message) (1/1) | page blocked by the extension; token requests at IdP: 0 | no | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 / {"detail":"OAUTH_INVALID_STATE"}; token requests at IdP: 1 | 1+1 |
| social-auth | conforming | allowed (1/1) | user=tester; token requests at IdP: 1 | allowed (1/1) | user=tester; token requests at IdP: 1 | no | user=tester; token requests at IdP: 1 / user=tester; token requests at IdP: 1 | 1+1 |
| social-auth | state-forged | BLOCKED request to the callback (integrity check on state failed) (1/1) | page blocked by the extension; token requests at IdP: 0 | BLOCKED request to the callback (integrity check on state failed) (1/1) | page blocked by the extension; token requests at IdP: 0 | no | AuthSessionError at /complete/oidc-kc/ The aut; token requests at IdP: 0 / AuthSessionError at /complete/oidc-kc/ The aut; token requests at IdP: 0 | 1+1 |
| social-auth | login-csrf | BLOCKED request to the callback (no transition for this message) (1/1) | page blocked by the extension; token requests at IdP: 0 | BLOCKED request to the callback (no transition for this message) (1/1) | page blocked by the extension; token requests at IdP: 0 | no | AuthSessionError at /complete/oidc-kc/ The aut; token requests at IdP: 0 / AuthSessionError at /complete/oidc-kc/ The aut; token requests at IdP: 0 | 1+1 |
| social-auth | code-injected | allowed (1/1) | user=moscan-attacker; token requests at IdP: 1 | allowed (1/1) | AuthResponseError at /complete/oidc-kc/ The au; token requests at IdP: 1 | no | user=moscan-attacker; token requests at IdP: 1 / AuthResponseError at /complete/oidc-kc/ The au; token requests at IdP: 1 | 1+1 |

### Bulwark, service-worker monitor of the RP

| Case | Scenario | Affected: bulwark-sw action | Affected: outcome | Fixed: bulwark-sw action | Fixed: outcome | Action differs | Without monitor (affected / fixed) | Runs |
|---|---|---|---|---|---|---|---|---|
| fastapi-sso | conforming | allowed (3/3) | Logged in as tester tester@example.org Alice T; token requests at IdP: 1 | allowed (2/2) | Logged in as tester tester@example.org Alice T; token requests at IdP: 1 | no | Logged in as tester tester@example.org Alice T; token requests at IdP: 1 / Logged in as tester tester@example.org Alice T; token requests at IdP: 1 | 3+2 |
| fastapi-sso | state-forged | answered 418 "match error!" without forwarding the callback (2/2) | monitor error page; token requests at IdP: 0 | answered 418 "match error!" without forwarding the callback (2/2) | monitor error page; token requests at IdP: 0 | no | Logged in as tester tester@example.org Alice T; token requests at IdP: 1 / Callback rejected by the library (SSOLoginErro; token requests at IdP: 0 | 2+2 |
| fastapi-sso | state-removed | answered 418 "match error!" without forwarding the callback (2/2) | monitor error page; token requests at IdP: 0 | answered 418 "match error!" without forwarding the callback (2/2) | monitor error page; token requests at IdP: 0 / monitor error page; token requests at IdP: 1 | no | Logged in as tester tester@example.org Alice T; token requests at IdP: 1 / Callback rejected by the library (SSOLoginErro; token requests at IdP: 0 | 2+2 |
| fastapi-sso | login-csrf | answered 418 "match error!" without forwarding the callback (2/2) | monitor error page; token requests at IdP: 0 | answered 418 "match error!" without forwarding the callback (2/2) | monitor error page; token requests at IdP: 0 | no | Logged in as moscan-attacker moscan-attacker@e; token requests at IdP: 1 / Callback rejected by the library (SSOLoginErro; token requests at IdP: 0 | 2+2 |
| fastapi-sso | login-csrf-cold | not active (service worker not installed) (1/1) | Logged in as moscan-attacker moscan-attacker@e; token requests at IdP: 1 | not active (service worker not installed) (1/1) | Callback rejected by the library (SSOLoginErro; token requests at IdP: 0 | no | Logged in as moscan-attacker moscan-attacker@e; token requests at IdP: 1 / Callback rejected by the library (SSOLoginErro; token requests at IdP: 0 | 1+1 |
| authlib-csrf | conforming | allowed (1/1) | Logged in as tester tester@example.org Alice T; token requests at IdP: 1 | allowed (1/1) | Logged in as tester tester@example.org Alice T; token requests at IdP: 1 | no | Logged in as tester tester@example.org Alice T; token requests at IdP: 1 / Logged in as tester tester@example.org Alice T; token requests at IdP: 1 | 1+1 |
| authlib-csrf | state-forged | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | no | Callback rejected by the library (MismatchingS; token requests at IdP: 0 / Callback rejected by the library (MismatchingS; token requests at IdP: 0 | 1+1 |
| authlib-csrf | state-removed | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | no | Callback rejected by the library (MismatchingS; token requests at IdP: 0 / Callback rejected by the library (MismatchingS; token requests at IdP: 0 | 1+1 |
| authlib-csrf | login-csrf | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | no | Logged in as moscan-attacker moscan-attacker@e; token requests at IdP: 1 / Callback rejected by the library (MismatchingS; token requests at IdP: 0 | 1+1 |
| authlib-csrf | login-csrf-cold | not active (service worker not installed) (1/1) | Logged in as moscan-attacker moscan-attacker@e; token requests at IdP: 1 | not active (service worker not installed) (1/1) | Callback rejected by the library (MismatchingS; token requests at IdP: 0 | no | Logged in as moscan-attacker moscan-attacker@e; token requests at IdP: 1 / Callback rejected by the library (MismatchingS; token requests at IdP: 0 | 1+1 |
| better-auth | conforming | allowed (1/1) | Login completed (session for tester@example.or; token requests at IdP: 1 | allowed (1/1) | Login completed (session for tester@example.or; token requests at IdP: 1 | no | Login completed (session for tester@example.or; token requests at IdP: 1 / Login completed (session for tester@example.or; token requests at IdP: 1 | 1+1 |
| better-auth | state-forged | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | no | Login completed (session for tester@example.or; token requests at IdP: 1 / ERROR Something went wrong CODE: state_mismatc; token requests at IdP: 0 | 1+1 |
| better-auth | state-removed | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | no | no response (HTTP 500); token requests at IdP: 0 / no response (HTTP 500); token requests at IdP: 0 | 1+1 |
| better-auth | login-csrf | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | no | ERROR Something went wrong CODE: please_restar; token requests at IdP: 0 / ERROR Something went wrong CODE: please_restar; token requests at IdP: 0 | 1+1 |
| better-auth | login-csrf-cold | not active (service worker not installed) (1/1) | ERROR Something went wrong CODE: please_restar; token requests at IdP: 0 | not active (service worker not installed) (1/1) | ERROR Something went wrong CODE: please_restar; token requests at IdP: 0 | no | ERROR Something went wrong CODE: please_restar; token requests at IdP: 0 / ERROR Something went wrong CODE: please_restar; token requests at IdP: 0 | 1+1 |
| fastapi-users | conforming | allowed (1/1) | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 | allowed (1/1) | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 | no | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 / {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 | 1+1 |
| fastapi-users | state-forged | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | no | {"detail":"ACCESS_TOKEN_DECODE_ERROR"}; token requests at IdP: 1 / {"detail":"ACCESS_TOKEN_DECODE_ERROR"}; token requests at IdP: 1 | 1+1 |
| fastapi-users | state-removed | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | no | {"detail":"ACCESS_TOKEN_DECODE_ERROR"}; token requests at IdP: 1 / {"detail":"ACCESS_TOKEN_DECODE_ERROR"}; token requests at IdP: 1 | 1+1 |
| fastapi-users | login-csrf | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | no | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 / {"detail":"OAUTH_INVALID_STATE"}; token requests at IdP: 1 | 1+1 |
| fastapi-users | login-csrf-cold | not active (service worker not installed) (1/1) | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 | not active (service worker not installed) (1/1) | {"detail":"OAUTH_INVALID_STATE"}; token requests at IdP: 1 | no | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 / {"detail":"OAUTH_INVALID_STATE"}; token requests at IdP: 1 | 1+1 |
| social-auth | conforming | allowed (1/1) | user=tester; token requests at IdP: 1 | allowed (1/1) | user=tester; token requests at IdP: 1 | no | user=tester; token requests at IdP: 1 / user=tester; token requests at IdP: 1 | 1+1 |
| social-auth | state-forged | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | no | AuthSessionError at /complete/oidc-kc/ The aut; token requests at IdP: 0 / AuthSessionError at /complete/oidc-kc/ The aut; token requests at IdP: 0 | 1+1 |
| social-auth | login-csrf | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | answered 418 "match error!" without forwarding the callback (1/1) | monitor error page; token requests at IdP: 0 | no | AuthSessionError at /complete/oidc-kc/ The aut; token requests at IdP: 0 / AuthSessionError at /complete/oidc-kc/ The aut; token requests at IdP: 0 | 1+1 |
| social-auth | code-injected | allowed (1/1) | user=moscan-attacker; token requests at IdP: 1 | answered 418 "match error!" after the Client's answer (Client did not answer 200) (1/1) | monitor error page; token requests at IdP: 1 | yes | user=moscan-attacker; token requests at IdP: 1 / AuthResponseError at /complete/oidc-kc/ The au; token requests at IdP: 1 | 1+1 |

### Bulwark, proxy monitor of the IdP

| Case | Scenario | Affected: bulwark-idp action | Affected: outcome | Fixed: bulwark-idp action | Fixed: outcome | Action differs | Without monitor (affected / fixed) | Runs |
|---|---|---|---|---|---|---|---|---|
| authlib-as-44681 | conforming | allowed (4/4) | authorization 302, token 200 | allowed (3/3) | authorization 302, token 200 | no | authorization 302, token 200 / authorization 302, token 200 | 4+3 |
| authlib-as-44681 | attack | allowed (1/1) | 302 -> http://evil.example/cb with error | allowed (1/1) | 400 | no | 302 -> http://evil.example/cb with error / 400 | 1+1 |
| authlib-as-44681 | unissued | BLOCKED token request (500) (1/1) | token 500 | BLOCKED token request (500) (1/1) | token 500 | no | token 400 / token 400 | 1+1 |
| authlib-as-41479 | conforming | allowed (3/3) | authorization 302, token 200 | BLOCKED token request (500) (1/3) / allowed (2/3) | authorization 302, token 200 / authorization 302, token 500 | not consistently (see runs) | authorization 302, token 200 / authorization 302, token 200 | 3+3 |
| authlib-as-41479 | attack | allowed (1/1) | 302 -> http://evil.example/cb with error | allowed (1/1) | 400 | no | 302 -> http://evil.example/cb with error / 400 | 1+1 |
| authlib-as-41479 | unissued | BLOCKED token request (500) (1/1) | token 500 | BLOCKED token request (500) (1/1) | token 500 | no | token 400 / token 400 | 1+1 |
| authlib-as-114619 | conforming | allowed (3/3) | authorization 302, token 200 | BLOCKED token request (500) (1/3) / allowed (2/3) | authorization 302, token 200 / authorization 302, token 500 | not consistently (see runs) | authorization 302, token 200 / authorization 302, token 200 | 3+3 |
| authlib-as-114619 | attack | allowed (1/1) | 302 -> http://localhost:9172/cb with id_token | allowed (1/1) | 302 -> http://localhost:9172/cb with error | no | 302 -> http://localhost:9172/cb with id_token / 302 -> http://localhost:9172/cb with error | 1+1 |
| authlib-as-114619 | unissued | BLOCKED token request (500) (1/1) | token 500 | BLOCKED token request (500) (1/1) | token 500 | no | token 400 / token 400 | 1+1 |

### Counts

- `runs/wpse/`: 57 run directories, 0 not counted (set-up failures, listed below), 57 counted.
- `runs/bulwark-sw/`: 57 run directories, 0 not counted (set-up failures, listed below), 57 counted.
- `runs/bulwark-idp/`: 60 run directories, 29 not counted (set-up failures, listed below), 31 counted.
- `runs/none/`: 42 run directories, 1 not counted (set-up failures, listed below), 41 counted.
- `runs/none-idp/`: 24 run directories, 6 not counted (set-up failures, listed below), 18 counted.

## Reading the tables

- WPSE blocks every callback whose `state` is missing, changed, or belongs to no login started in that browser
  (`Integrity check failed` / `Blocked request` in `wpse-background-console.log`), before the Client sees it, on the
  affected and on the fixed release alike. It therefore protects the user of the affected releases of fastapi-sso,
  Authlib, better-auth and fastapi-users, and tells nothing about which release is running. Code injection with the
  session's own state (python-social-auth) is allowed on both releases.
- Bulwark's service worker behaves the same way for the state (418 "match error!" without forwarding). Without a
  previous visit it is not installed and does nothing. In the social-auth code-injection run it forwards the callback
  on both releases; the affected Client logs the attacker's account in, the fixed Client answers 403 and the monitor
  replaces that answer by its 418 page (it accepts only 200). The difference is the Client's, not a check of the monitor.
- Bulwark's IdP monitor lets the three advisory requests through on both releases (it checks the code/redirect URI
  binding at the token endpoint, not registered redirect URIs or response types). It does enforce: a token request with
  an unissued code is answered 500 on both. In 2 of 19 conforming runs it also answered 500 to a valid token request
  (table lookup before the insert of the same code; both on fixed releases, unrelated to the release).
- In Playwright's log the 418 of the service worker after a rewritten redirect is attributed to the preceding POST;
  the final URL and page identify it.

## Attempts not counted (kept in `runs/`)

- `none/fastapi-sso-0.18.0-conforming-1`: Chromium 120 did not start.
- `bulwark-idp/authlib-as-44681-*`: 1.6.11 conforming 1-7, attack 1-5, unissued 1-5; 1.6.12 all scenarios 1-4. Set-up
  errors: mitmproxy could not write its configuration directory (1), wrong authority in the configuration (2, 3),
  Authlib refusing http behind the proxy (4, 5), adapter not re-presenting the request at response time (6, 7).
- `none-idp/authlib-as-44681-*-1`: before `AUTHLIB_INSECURE_TRANSPORT` was set.
- Counted, but with an unreliable IdP event count: the first lane of `wpse/fastapi-sso-*` and `wpse/authlib-csrf-*`
  (attempt 1; 2 for 0.18.0 conforming) and `bulwark-sw/fastapi-sso-*` attempt 1 (2 for 0.18.0 conforming) ran while
  another lane used the same Keycloak client; the count was made lane-specific afterwards and the runs repeated.

## Limits

One run per cell in most cells. Five Client cases and three IdP cases of 36. The IdP monitor was run only in front
of Authlib's server; Pocket ID and Tinyauth (code not bound to the client) deliver the code without an HTTP redirect
of the authorization endpoint, which the generated monitor requires to record a code; not run.
