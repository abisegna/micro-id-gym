# runA9 - Class A group A9 (authorization servers, token/authorize endpoint, I-model)

Scope: the 11 A9 advisories of NOT-RUN-PLAN.md. Shipped models and jar used unchanged
(`frontend/msc-logger-2/msc-logger-2.jar`, SHA-256 prefix `e81bdc65b3e743f1`; models
`reference-oidc-idp-code.json`, `reference-oidc-idp-authz.json`). Ports 12200-12249. Verdict counts come only
from the raw `runs/*/checker-report.json`. 5 attack + 5 conforming per release.
Versions are the advisory's own affected range / first-patched-version field (read from
`https://api.github.com/advisories/<GHSA>`).

## RUN

### fosite - GHSA-v3q9-2p3m-7g43 / CVE-2020-15222 - DETECTED (I19)
- Affected `< 0.31.0` (ran v0.30.0) / fixed `0.31.0` (ran v0.31.0). Go server built against each version
  (`fosite-src/main.go`, `storage.NewMemoryStore()`, one `private_key_jwt` client, JWKS served at `/jwks`,
  `/authorize` with a fixed session so no login UI). Driver `run_fosite.py`, model `model-fosite.json`.
- Reconstruction (**): advisory PoC uses `client_credentials`; the shipped model is the authorization-code
  flow, so the same condition (jti uniqueness not enforced) is reproduced on `authorization_code` token
  requests - two token requests, two codes, one session (shared `state`), the SAME jti on both
  `client_assertion`s. The Logger records `client_assertion.jti` as a tag before redaction.
- Raw verdict: I19 `fail` 5/5 on v0.30.0 attack, `pass` 5/5 on v0.31.0 attack (fixed returns
  `jti_known`), I19 `pass` 5/5 on both conforming. Attack runs also carry non-distinguishing
  `unexpected:duplicate:*` (two flows in one session) on BOTH releases; conforming runs violate nothing.

### hydra - GHSA-3p3g-vpw6-4w66 / CVE-2020-5300 - NOT-RUN (counted with fosite)
- Affected `< 1.4.0` / fixed `1.4.0`. Identical flaw and identical PoC as the fosite advisory (missing jti
  uniqueness in `private_key_jwt`), and NOT-RUN-PLAN row 29 says to run it on a fosite example server or
  count it with hydra. Demonstrated on fosite above (I19); not separately deployed (hydra's
  authorization-code flow needs an external login/consent provider, which the fosite example server avoids).

### better-auth - GHSA-7w99-5wm4-3g79 / CVE-2026-53518 - NOT-DETECTED (race, see cause)
- Affected `< 1.6.11` (ran 1.6.10) / fixed `1.6.11`. `@better-auth/oauth-provider` legacy `oidcProvider`,
  in-memory adapter, `node:24-bookworm`. Driver `run_race.py` (reuses backlog/item2-betterauth server.mjs),
  model `model-ba.json`. Attack = two concurrent `authorization_code` token requests with the same code.
- Cause: with the in-memory adapter under Node's single-threaded event loop the non-atomic
  find-then-delete does not interleave. A direct 12/12 probe and the 5 attack runs on the affected release
  all issue exactly one token. Raw verdict: I14 `pass` in all 10 attack runs (both releases) -> 0/5 on
  affected, not 5/5. Per the brief's race rule this is NOT-DETECTED (race does not reach 5/5).

## NOT-RUN (cause per advisory)
Not deployed in this run; each needs new multi-container infrastructure and/or an interactive login/consent
provider that the shared machine and this run's budget did not allow. Honest NOT-RUN, not a miss:

- workers-oauth-provider GHSA-qgp8-v765-qxx9/CVE-2025-4144 (I8,I9) and GHSA-4pc9-x2fx-p7vj/CVE-2025-4143
  (C1,I1), `< 0.0.5` / `0.0.5`: needs the Cloudflare workerd runtime and a demo OAuth app implementing the
  login/approve handler (CVE-2025-4143 also needs the app's auto-re-authorization logic).
- doorkeeper-openid_connect GHSA-m6vc-f87m-cc2h/CVE-2026-44476 (I17), `1.9.0` / `1.10.0`: Rails app with
  dynamic client registration and an interactive login/consent (I17 is authorization-code; the advisory PoC
  is client_credentials).
- nocodb GHSA-8m7c-hf24-5g47/CVE-2026-47386 (I14), `<= 2026.05.0` / `2026.05.1`: race (like better-auth,
  5/5 not guaranteed) plus heavy single-image SSO-client setup.
- zitadel GHSA-xqxv-4jc2-x56x/CVE-2026-55672 (I2,I3,I18), affected/fixed pseudo-version
  `1.80.0-v2.20.0.20260616131956-0973b074b488`: needs PostgreSQL, two OIDC clients and a login flow.
- openam GHSA-4v2w-2wqp-mc85/CVE-2026-48717 (I8,I9), `<= 16.0.6` / `16.1.1`: heavy Java app-server with a
  slow first-run configurator; deterministic attack but multi-step config.
- traQ GHSA-8cfq-jgf7-8m27/CVE-2026-63198 (I20), affected/fixed pseudo-version
  `1.0.0-rc.2.0.20260629134940-5510fe8aa9bb`: needs MariaDB and a prior partial-consent state.
- backstage GHSA-wqvh-63mv-9w92/CVE-2026-32235 (C1,I1), `< 0.27.1` / `0.27.1`: large Node backend with the
  experimental OIDC provider + DCR/CIMD features enabled and an interactive consent.

## Leftovers
None. All containers created (msc-runa9-ba-aff, msc-runa9-ba-fix, msc-runa9-fosite) were removed. No image
was pulled or built into Docker for this run (reused pre-existing node:24-bookworm and golang:1.21). Keys,
binaries and npm/build caches are in the session scratchpad only, never in the repo. No shared Keycloak, no
msc-study realm, no port outside 12200-12249 was touched.
