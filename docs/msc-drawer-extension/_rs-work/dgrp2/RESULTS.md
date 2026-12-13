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

## Disk note (not the blocker in the end)

The first pre-case check read 11.83 GiB free (below the 12 GiB floor), so work paused. The shared disk
then recovered to 17-22 GiB as other agents freed space, so the dex case below WAS attempted. Disk was
re-checked before each pull and stayed 17-22 GiB throughout. Final free: ~21.8 GiB.

## Per-advisory assessment

### 1. GHSA-m9hp-7r99-94h5 — dex (+ goxmldsig) ** reconstruction  [ATTEMPTED]
- Product: github.com/dexidp/dex. Affected < 2.27.0; fixed 2.27.0 (also goxmldsig < 1.1.0 / 1.1.0).
- Advisory flaw: SAML connector signature-validation bypass (CVE-2020-15216 in goxmldsig) plus
  encoding/xml namespace-prefix and directive-comment instabilities (CVE-2020-29509/10/11).
- Reconstruction (**) built: a SAML Response carrying the genuine signed assertion plus a prepended
  FORGED unsigned assertion with a different NameID (XML signature-wrapping), the class of attack the
  goxmldsig bypass + encoding/xml instabilities enable. Signing script (signxml) and a conforming
  assertion template were written; see scratchpad.
- What ran: official images ghcr.io/dexidp/dex:v2.26.0 (affected) and v2.27.0 (fixed) both start and
  serve. The SP-initiated flow was driven to the point where dex emits its AuthnRequest and expects a
  SAML Response at its callback. Captured: dex uses the HTTP-POST binding for the AuthnRequest;
  ACS/Audience = http://localhost:13350/dex/callback; it federates SAML into OIDC (consumes the
  assertion, then issues an OIDC authorization code to the downstream client).
- BLOCKER (class C — requirement missing): the shipped SAML SP model
  (config/reference-saml-sso.json) cannot bind to dex's flow and I may not change it (class A):
    * T1 requires the AuthnRequest in the query (HTTP-Redirect binding); dex uses HTTP-POST binding.
    * trustedSigners is pinned to the shared Keycloak realm msc-study cert, and S1 pins the ACS to
      http://localhost:5060/acs; dex's ACS is /dex/callback and it trusts a different signer. These
      are value edits, but dex cannot be pointed at the msc-study realm either (reconfiguring the
      shared Keycloak's realms/clients is forbidden by the brief).
    * S26 (the requirement that discriminates affected vs fixed: account served = signed subject)
      needs T4 app-access whose response names the account; dex serves no SP app-access, it returns
      an OIDC code, so T4/S26 never bind. A passive, message-level S22/S23 check on the forged
      Response would fire identically on both versions and so cannot discriminate affected from fixed.
  A model matching dex's POST-binding, SAML->OIDC-federating flow would have to be built; class A
  forbids it.
- Status: NOT-DETECTED — cause: class C, shipped SAML model does not fit dex's flow; measurement not
  possible without a new model. The goxmldsig bypass was NOT independently reproduced (out of scope
  for a checker verdict once the model-fit gap was established). No verdict counts (checker not run).

### 2. GHSA-j2hr-q93x-gxvh — ssoready ** reconstruction
- Product: github.com/ssoready/ssoready. Affected < 0.0.0-20241009153838-7f92a0630439;
  fixed that pseudo-version (Docker tag sha-7f92a06).
- Advisory flaw: XML signature bypass via differential XML parsing. CAVEAT: reporter and maintainer
  explicitly withheld the precise mechanism ("agreed to not disclose it in detail publicly"), so any
  reconstruction is a best-guess payload, not the disclosed one.
- Status: NOT-VERIFIABLE. Primary cause: the attack mechanism is undisclosed, so a faithful
  reconstruction of the advisory's attack cannot be built (a guessed payload could not be told apart
  from a tool miss). Secondary: ssoready is a SAML middleware with the same shipped-model-fit gap as
  dex (class C) — not measurable with reference-saml-sso.json under class A. Not run.

### 3. GHSA-52jx-g6m5-h735 — fleet ** reconstruction
- Product: github.com/fleetdm/fleet/v4. Affected (multiple ranges) < 4.53.2, 4.54.0-4.58.0,
  4.62.0-4.62.3, 4.63.0-4.63.1, 4.64.0-4.64.1; fixed 4.53.2 / 4.58.1 / 4.62.4 / 4.63.2 / 4.64.2.
- Advisory flaw: improper SAML response validation; forged assertions grant access (JIT can create
  admin). No wire payload given in the advisory (named flaw only).
- Status: NOT-VERIFIABLE. Cause: the advisory gives no wire payload to reproduce, the full stack is
  heavy (fleet server + MySQL + Redis + SAML IdP), and it carries the same shipped-model-fit gap as
  dex (class C). As the task anticipated for this case. Not run.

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
- Status: OUT OF SCOPE (not run). Primary cause: the component is under a commercial, source-available
  licence (BSL 1.1), not open source, so it fails brief selection condition 3. Secondary: no shipped
  requirement covers token-endpoint client-authentication (class C), and self-hosted Sentry is an
  extremely heavy multi-service stack.

## Leftovers

None running. Created and then removed: dex containers and images (ghcr.io/dexidp/dex:v2.26.0,
v2.27.0) and a signing image (msc-dgrp2-signer). Pre-existing dex images (v2.34.0, v2.35.0, another
agent's) were left untouched. No networks/volumes/realms created; the shared Keycloak was not touched.
No files deleted; no tracked file changed. Scratchpad (jar, advisory JSON, dex config + signing
script): /private/tmp/claude-501/s/326614501222/scratchpad/dgrp2/ .
