# dgrp2 — class D reconstruction cases (SAML response / OAuth token)

Date: 2026-12-13. Tag: dgrp2. Ports reserved 13350-13399 (none used).
Class A: no shipped model, Logger, Checker or jar changed.

## Pinned jar

- Source: `git show HEAD:frontend/msc-logger-2/msc-logger-2.jar` (HEAD = 716fc8997809).
- jar_sha256 = `eb84f584e5ef0d4c5c1e18f81720257eb4a21bf3a6883fc0fca4af0c22ad8f84`.
- DISCREPANCY: task instruction expected prefix `6ae59d5a`; brief expected `b8bfd6fa`
  (commit 371e9ad0). Neither matches. HEAD has advanced many model commits past 371e9ad0
  (SAML S20-S26, WS-Fed W1-W7, presented-token R1-R9, device-grant D2, EncryptedAssertion).
  The jar at HEAD is a legitimate committed artifact and a superset of the briefed one, so it
  was pinned and recorded as-is. Not a missing requirement; a stale SHA in the brief/task.

## Blocking condition: disk below floor

Before any case (BRIEF "Disk" rule / task rule): `df -k /System/Volumes/Data` = **11.83 GiB free**,
below the 12 GiB floor. Machine shared with many active agents (race7w, heavy1, heavy2, c3m2,
tokrest, a9rest, zitadel, authentik, mariadb, postgres x3). Docker system df: 28.96 GB images.
The brief notes Docker already crashed once when the disk filled. All four cases require pulling
new heavy images (SAML federation stacks; fleet and sentry multi-service). Starting any of them
would push the disk further below the floor. Per the stop rule, no case was run.

## Per-advisory assessment (from advisory text only; nothing run)

### 1. GHSA-m9hp-7r99-94h5 — dex (+ goxmldsig) ** reconstruction
- Product: github.com/dexidp/dex. Affected < 2.27.0; fixed 2.27.0 (also goxmldsig < 1.1.0 / 1.1.0).
- Advisory flaw: SAML connector signature-validation bypass (CVE-2020-15216 in goxmldsig) plus
  encoding/xml namespace-prefix and directive-comment instabilities (CVE-2020-29509/10/11).
- Reconstruction (**) that WOULD be built: a forged SAML response whose signed element is swapped
  for an unsigned/injected one (signature-wrapping / comment-truncation) accepted by the vulnerable
  SAML connector. Maps to MSC Drawer SAML S22/S23 (signature & wrapping) and S26 (account served =
  signed subject).
- Status: NOT-RUN. Cause: disk below 12 GiB floor. Feasibility otherwise moderate (dex official
  image + one upstream SAML IdP).

### 2. GHSA-j2hr-q93x-gxvh — ssoready ** reconstruction
- Product: github.com/ssoready/ssoready. Affected < 0.0.0-20241009153838-7f92a0630439;
  fixed that pseudo-version (Docker tag sha-7f92a06).
- Advisory flaw: XML signature bypass via differential XML parsing. CAVEAT: reporter and maintainer
  explicitly withheld the precise mechanism ("agreed to not disclose it in detail publicly"), so any
  reconstruction is a best-guess differential-parsing / wrapping payload, not the disclosed one.
- Status: NOT-RUN. Cause: disk below 12 GiB floor. Secondary caveat: undisclosed mechanism weakens
  reconstruction fidelity even if run.

### 3. GHSA-52jx-g6m5-h735 — fleet ** reconstruction
- Product: github.com/fleetdm/fleet/v4. Affected (multiple ranges) < 4.53.2, 4.54.0-4.58.0,
  4.62.0-4.62.3, 4.63.0-4.63.1, 4.64.0-4.64.1; fixed 4.53.2 / 4.58.1 / 4.62.4 / 4.63.2 / 4.64.2.
- Advisory flaw: improper SAML response validation; forged assertions grant access (JIT can create
  admin). No wire payload given in the advisory (named flaw only).
- Status: NOT-VERIFIABLE. Cause: full stack is heavy (fleet server + MySQL + Redis + SAML IdP) and
  disk is below floor; advisory gives no payload to reproduce. Both causes independently block it,
  as the task anticipated.

### 4. GHSA-hgj4-h2x3-rfx4 — sentry ** reconstruction
- Product: pip `sentry`. Affected >= 10.0.0, < 23.7.2; fixed 23.7.2.
- Advisory flaw: incorrect credential validation on OAuth token requests — an attacker can obtain a
  valid access token for another user during the token exchange (authorization-server-side client
  credential validation, RFC 6749 token endpoint).
- LICENCE: Sentry 23.7.2 LICENSE = Business Source License 1.1 (Functional Software, Inc.); GitHub
  license API returns no SPDX id. BSL 1.1 is source-available/commercial, NOT OSI open source. This
  FAILS brief selection condition 3 ("affected and a fixed release are open source"). Out of scope on
  licence grounds.
- Model note: the flaw is on the authorization server validating client authentication at the token
  endpoint; MSC Drawer's shipped requirements (SAML S, WS-Fed W, presented-token R, ID-token iss/aud,
  device-grant D) do not include a token-endpoint client-authentication requirement, so even if run
  this is likely class B/C (requirement missing).
- Status: NOT-RUN. Cause (primary): out of scope — commercial BSL licence. Secondary: self-hosted
  Sentry is an extremely heavy multi-service stack and disk is below floor.

## Leftovers

None. No containers, images, networks, volumes, or realms created. No files deleted. No git state
changed. Scratchpad: /private/tmp/claude-501/s/326614501222/scratchpad/dgrp2/ (pinned jar + advisory JSON).
