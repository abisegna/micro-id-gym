# tokrest - the six presented-token cases left NOT-RUN by runA1112

Recipe: tool/RECORDING.md; shipped R1-R10b presented-token model; pinned Checker jar e81bdc65
(commit 74edc8e0); 5 attack + 5 conforming per release; verdict ONLY from each run's raw
checker-report.json (R6 discriminator, per CRITERION-DECISION.md). Reconstructions marked **.
Honesty-first: every number comes from a produced file; cases that could not be run say exactly why.

## Result (retry pass 2026-12-13, disk healthy)

| # | Advisory | Product | aff / fix | req | attack | affected R6 | fixed R6 | status |
|---|---|---|---|---|---|---|---|---|
| 54 | GHSA-mcgx-2gcr-p3hp (CVE-2023-25574) | jupyterhub-ltiauthenticator | 1.3.0 / 1.5.1* | R5 sig | ** | FAIL 5/5 | pass 0/5 | DETECTED |
| 51 | GHSA-jjhc-v7c2-5hh6 (CVE-2026-35030) | litellm | <1.83.0 / 1.83.0 | none | - | - | - | NOT-VERIFIABLE |
| 55 | GHSA-g5h5-m4hm-xjrr (CVE-2026-55669) | zitadel JWT IdP (aud) | 4.15.1 / 4.15.2 | R1 aud | ** | - | - | NOT-RUN (flow) |
| 56 | GHSA-v77h-2w3m-94hx (CVE-2026-56665) | zitadel JWT IdP (exp) | 4.15.1 / 4.15.2 | R3 time | ** | - | - | NOT-RUN (flow) |
| 53 | GHSA-xwmw-prc4-v3cr | obot | v0.22.1 / v0.23.0 | R1 aud | ** | - | - | NOT-RUN (not reconstructable) |
| 49 | GHSA-r4v8-9hgx-vm6m (CVE-2018-11047) | UAA | 4.19.1 / 4.19.2 | R9 kind | ** | - | - | NOT-RUN (no image) |

*1.5.1: the advisory's named patch 1.4.0 fixes by REMOVING LTI 1.3 (its CHANGELOG; no lti13 module);
1.5.1 is the reintroduction that validates the signature. See CASE-54.

## DETECTED: case 54 jupyterhub-ltiauthenticator (runs-54/, 20 runs)
LTI 1.3 launch id_token presented as the id_token form param to /hub(/lti13)/oauth_callback; R5 is the
discriminator. Affected 1.3.0 decodes with verify=False (raw: signature='invalid', served 302) ->
R6 fail 5/5. Fixed 1.5.1 rejects the bad signature (HTTP 400) -> R6 pass 5/5. Conforming (valid sig)
served, no violations, on both. Setup under jhub-setup/ (configs + the thin handler-routing shim that
only re-adds 1.3.0's own unmodified login/callback handlers; the vulnerable decode is untouched).

## NOT-RUN causes (sharpened this pass)
- 55/56 zitadel: deployment + JWT-IdP config + the classic-login external-IdP flow all succeed up to
  ZITADEL's /ui/login/login/jwt/callback, but ZITADEL rejects the scripted header-injected callback
  BEFORE verification (never fetches the JWKS), requiring its internal interactive login session; the
  external JWT cannot be presented to the validation path over HTTP in a passive recording. (Not disk.)
- 53 obot: the cross-audience token is minted by Obot's own flow with Obot's own key; it cannot be
  forged/presented using an external IdP, and reproducing it needs the DCR+consent chain (request-side,
  out of passive scope). Not reconstructable as a passive presentation.
- 49 UAA: no runnable 4.19.x image; 2018 Gradle war/Tomcat harness not built; plus an open question
  whether the unmodified Logger derives kind=refresh for a UAA refresh JWT (else class B).
- 51 litellm: NOT-VERIFIABLE - the advisory is an OIDC userinfo cache-key collision (token[:20] key),
  not an omitted presented-token check; outside the selection condition. No run forced.

## Leftovers
Nothing left running: all my containers (msc-rs-tokrest-zit/-pg/-jhub), the zitadel image I pulled
(v4.15.1) and my network were removed. Pre-existing images (node:24-bookworm, postgres:16-alpine) kept.
No key files; recorded events hold claims + an HMAC tag, not raw tokens (no serialized JWT present). Scratch
build/venv trees live under scratchpad/tokrest, not the repo.
