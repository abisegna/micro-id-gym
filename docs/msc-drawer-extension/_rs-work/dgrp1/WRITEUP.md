# dgrp1 — class D reconstruction cases (**)

Tag dgrp1. Ports 13300-13349. Pinned Checker/proxy jar: frontend/msc-logger-2/msc-logger-2.jar,
jar_sha256 = 6ae59d5a414ac834 (commit 637b5188). Note: repo HEAD (716fc899) had already drifted one
unrelated commit ahead (SAML EncryptedAssertion), whose jar is eb84f584; the brief's explicitly pinned SHA
6ae59d5a was used, extracted from 637b5188. No shipped model/Logger/Checker/jar modified; frontend/ read only.

Criterion (CRITERION-DECISION.md): an advisory is DETECTED iff its requirement is violated 5/5 on the
affected attack and 0/5 on the fixed attack; conforming-run violations on other requirements are reported
separately as model limits.

## Cases

1. GHSA-xv3q-jrmm-4fxv + GHSA-583x-23h9-f5w7 (same bug, CVE-2023-22893) — Strapi Cognito ID Token not
   verified. Affected @strapi/plugin-users-permissions 4.5.6, fixed 4.6.0 (npm official artifacts, run in
   node:18 containers, programmatic boot bypassing the admin build).
   STATUS: DETECTED. Requirement R6 (notServedIfViolated) violated 5/5 affected-attack, 0/5 fixed-attack;
   both conforming cells clean; no token leakage; 20/20 raw checker-report.json. See strapi-cognito/.

2. GHSA-2x32-jm95-2cpx (CVE-2020-27847) — dex SAML signature-validation bypass. Affected < 2.27.0, fixed
   2.27.0 (official ghcr images v2.26.0 / v2.27.0 pulled). Root cause confirmed from the shipped source
   (fix = mattermost xml-roundtrip-validator). STATUS: NOT-RUN — see dex-saml/NOT-RUN.md.

3. GHSA-433w-mm6h-rv9p — netlify gotrue SAML auth bypass (goxmldsig/gosaml2 XSW). Affected < 1.0.0, fixed
   1.0.0. No official images; source build required. STATUS: NOT-RUN — see gotrue-saml/NOT-RUN.md.

The two SAML cases were not fabricated: they need a stateful signing SAML IdP, a version-distinguishing
XSW / go-xml round-trip payload, and (for gotrue) a source build of both releases, none completable and
verifiable within this task's budget. Honesty-first: reported as NOT-RUN with the exact cause.

## Leftovers
Nothing left running. Containers msc-dgrp1-strapi-aff/-fix removed; node:18-bookworm image (pulled here)
removed; host issuer/dummy stopped. dex images v2.26.0/v2.27.0 were pulled and are removed at case close.
Pre-existing images (golang, postgres, node:24, dex v2.34/v2.35, the shared Keycloak) untouched.
