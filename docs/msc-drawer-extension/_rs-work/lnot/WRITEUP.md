# lnot - the 35 login advisories with group "L / INCLUDE" and status NOT-RUN

Tag lnot. Ports 12900-12949. Reference jar: a fixed copy of HEAD (637b5188) extracted with
`git show HEAD:frontend/msc-logger-2/msc-logger-2.jar`, SHA-256 `6ae59d5a414ac8348c3591cae71684d1e5e83a1579dfeccac329b3b60c4c9713`,
recorded in each case's `result.json`. Shipped models/Logger/Checker/jar were not modified. Verdicts come only
from the raw `runs/*/checker-report.json`, aggregated by `summarize.py` into `result.json`. 5 attack + 5
conforming per release.

## Run in lnot (DETECTED)

- hydra GHSA-3p3g-vpw6-4w66 / CVE-2020-5300 - DETECTED (I19) **. oryd/hydra v1.3.2 / v1.4.1 (Docker Hub; no
  v1.4.0 image exists, first fixed image is v1.4.1). private_key_jwt jti reuse reproduced on the
  authorization-code flow. `woap`... see `hydra-3p3g/`. Commit ecc2f030.
- @cloudflare/workers-oauth-provider GHSA-qgp8-v765-qxx9 / CVE-2025-4144 - DETECTED (I9) **. npm 0.0.4 / 0.0.5
  under `wrangler dev --local` (workerd). PKCE downgrade (authorize without code_challenge, token with
  code_verifier). I9 fail 5/5 affected, pass 5/5 fixed; I8 fails on both (identical forged message).
  `woap-qgp8/`. Commit 04200999.
- @cloudflare/workers-oauth-provider GHSA-4pc9-x2fx-p7vj / CVE-2025-4143 - DETECTED (I1) **. Same runtime.
  authorize with an unregistered redirect_uri; 0.0.4 answers 302 with a code, 0.0.5 rejects. I1 fail 5/5
  affected, pass 5/5 fixed; C1 fails on both. `woap-4pc9/`. Commit 04200999.

## Owned by live sibling agents (not duplicated in lnot)

- social-auth-core GHSA-vq6g-g6c7-5f2j - in `drive3/case3-socialauth` (sibling, in progress).
- sigstore GHSA-hm8f-75xx-w2vr - in `runA10` (sibling, sig-410/sig-420 runs in progress).
- Nginx-UI GHSA-44xr-mrhh-qm78 - in `runA10` (Casdoor SSO; sibling, in progress).

## Not run - heavy multi-container / interactive login or consent (cause per case; see runA9 for A9)

- backstage GHSA-wqvh-63mv-9w92: Node backend, experimental OIDC provider + DCR, interactive consent.
- doorkeeper-openid_connect GHSA-m6vc-f87m-cc2h: Rails app + dynamic registration + interactive login/consent.
- nocodb GHSA-8m7c-hf24-5g47: race (5/5 not guaranteed) + heavy single-image SSO-client setup.
- zitadel GHSA-xqxv-4jc2-x56x: PostgreSQL + two OIDC clients + login flow.
- openam GHSA-4v2w-2wqp-mc85: heavy Java app-server with a slow first-run configurator.
- traQ GHSA-8cfq-jgf7-8m27: MariaDB + a prior partial-consent state.
- concrete5 GHSA-w8fp-3gwq-gxpw: full CMS deploy; affected release sends no state (conforming deviates).
- wildfly-elytron GHSA-5565-3c98-g6jc / CVE-2024-12369: WildFly app-server; affected release sends no nonce,
  so its conforming runs already miss the nonce requirement (NOT-DETECTED risk even before the attack).

## Not run - artifact availability

- opensaml GHSA-qwwj-qj3f-9hv7 / CVE-2011-1411: affected 2.4.x / 2.5.0 are 404 on Maven Central; only on the
  Shibboleth repository, not an allowed registry (confirmed in runA78). EXCLUDED-REVIEW by availability.

## Not run - public cloud provider only

- sensiolabs/connect GHSA-6wqp-7g94-f69j: the provider is SymfonyConnect (public service); no local IdP.

## Class B - a requirement is missing from a shipped model (not built, per brief)

- keycloak-services GHSA-hq3p-w4xv-x7vp / CVE-2026-7571: needs a new I-id (response_type answered is one allowed
  for the client); clause weak (RFC 6749 4.2.2.1, no MUST on the AS), attack is a reconstruction from fix
  commit 56bbfa3d. Reported as class B.

## Class C - needs a Logger or Checker change (not built, per brief / class A rules)

- ruby-saml GHSA-36p7-xjw8-h6f2 / CVE-2016-5697: Logger must read an EncryptedAssertion.
- saml2-js GHSA-mfcp-34xw-p57x: Logger must read an EncryptedAssertion.
- keycloak-services GHSA-794g-x443-36f7 / CVE-2026-2092: Logger must read an EncryptedAssertion.
- simplesamlphp GHSA-j4qf-3w33-8cgc / CVE-2017-18122: Logger must read SAML 1.x Responses + new transition set.
- openam-federation-library GHSA-4mh8-9wq6-rjxg / CVE-2023-37471: SAML 1.x reader (no 1.x transitions in model).
- openam-oauth2 GHSA-f2cx-463q-7m2c / CVE-2026-47426: Logger must verify client_assertion signature per client.

## Class D - EXCLUDED-REVIEW (attack not given by allowed texts, or cloud/licence); reported as-is

strapi GHSA-xv3q-jrmm-4fxv, strapi GHSA-583x-23h9-f5w7 (AWS Cognito, cloud); sentry GHSA-hgj4-h2x3-rfx4
(licence); netlify/gotrue GHSA-433w-mm6h-rv9p, dex GHSA-2x32-jm95-2cpx, dex GHSA-m9hp-7r99-94h5, ssoready
GHSA-j2hr-q93x-gxvh, fleet GHSA-52jx-g6m5-h735, ruby-saml GHSA-4vc4-m8qh-g8jm, ruby-saml GHSA-754f-8gm6-c4r2,
omniauth-saml GHSA-hw46-3hmr-x9xv, ruby-saml GHSA-9v8j-x534-2fx3 (no wire mechanism in the allowed texts).

## Leftovers

None running. Containers msc-lnot-hydra-* and msc-lnot-woap-* and the images oryd/hydra:v1.3.2 / v1.4.1 were
removed. node:24-bookworm (pre-existing) was reused and kept. Throw-away keys, node_modules and build caches are
in the session scratchpad only. The shared Keycloak, port 8765 and the ports outside 12900-12949 were untouched.
