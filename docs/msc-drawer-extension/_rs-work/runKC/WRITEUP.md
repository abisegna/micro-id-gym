# runKC: Keycloak class A groups A1 and A2

Scope: the Keycloak class-A cases of NOT-RUN-PLAN.md, group A1 (Keycloak as SAML SP via broker) and A2 (Keycloak as
authorization server). Driver style of `passive2/item2-kc-device`: a Python driver sets up the realm through the
admin API, drives the flow through the MSC Logger StandaloneProxy (main `msc-logger-2.jar`), and records
`events.jsonl`; each run is re-checked with a shipped model filled with deployment values; the verdict is read from
each run's raw `checker-report.json`. No model, Logger, Checker or jar was changed (class A). Ports 11800-11849 only.
Reference jar used (working tree): SHA-256 prefix `e81bdc65b3e743f1` (recorded in each `results.json`).

## Results

| group | advisory | releases (affected/fixed) | kind | detector | affected-attack | fixed-attack | conforming | status |
|---|---|---|---|---|---|---|---|---|
| A2 | GHSA-cjm2-j6cm-6p6m / CVE-2026-3872 | 26.5.6 / 26.5.7 | PoC | I1 | fail 5/5 | 0/5 (not eval) | clean 10/10 | **DETECTED** |
| A2 | GHSA-j97h-3f8r-mrjr / CVE-2026-11800 | 26.6.3 / 26.6.4 | reconstruction | R6 | fail 5/5 | 0/5 (pass) | clean 10/10 | **DETECTED** |
| A2 | GHSA-7fpj-9hr8-28vh / CVE-2023-0657 | 24.0.2 / 24.0.3 | reconstruction | (R9+R6) | not reproduced | - | - | **NOT-VERIFIABLE** |
| A1 | GHSA-gf2j-7qwg-4f5x / CVE-2018-14637 | 4.5.0 / 4.6.0 | - | (S27/S28) | - | - | - | **NOT-VERIFIABLE** |
| A1 | GHSA-4fgq-gq9g-3rw7 / CVE-2019-10201 | 6.0.1 / 7.0.0 | - | (S22/S23/S26) | - | - | - | **NOT-VERIFIABLE** |

- **cjm2 — DETECTED (PoC).** Wildcard-redirect client; authorization request with `redirect_uri=.../allowed/..;/attacker`.
  Affected 26.5.6 redirects the code to the bypassing URI (I1 fail); fixed 26.5.7 refuses (no T2, I1 not evaluable).
  C1 (the request's redirect_uri) fails in both attack cells (same forged request) and is reported separately. See
  `cjm2/CASE.md`.
- **j97h — DETECTED (reconstruction).** JWT Authorization Grant (`jwt-bearer`) with a federated IdP on a hardcoded
  public key. Attack: assertion signed HS256 whose HMAC secret is the DER of the IdP RSA public key; before each run
  the realm key cache is cleared so the (pre-fix) hardcoded-key loader registers its HMAC key. Affected 26.6.3 issues
  a token (R6 fail); fixed 26.6.4 rejects (R6 pass). R7 (alg not in `[RS256]`) fails in both attack cells. First use
  of the presentation block on a token endpoint (`presentation.to = AS`): R6 reads the token response as served with
  no Checker change. See `j97h/CASE.md`.
- **7fpj — NOT-VERIFIABLE.** Only the 24.0.2/24.0.3 pair is on quay (22.0.x absent). A genuine Keycloak logout token
  was captured, but the affected 24.0.2 token-exchange path already enforces the token type and rejects it
  ("subject_token supports access tokens only" / "subject_token validation failure"); the advisory publishes no PoC
  and the "validating signatures locally" (brokered external-IdP) path could not be reproduced without guessing an
  undocumented configuration. Reported as a reconstruction limit, not a MSC Drawer miss. See `7fpj/CASE.md`.
- **A1 — NOT-VERIFIABLE.** No deployable official image: Docker Hub `jboss/keycloak` has been removed; quay has no 4.x;
  quay `6.0.1`/`7.0.0` are schema-1 manifests that current Docker refuses to pull. See `A1/CASE.md`.

## Criterion (CRITERION-DECISION.md)
A requirement detects an advisory when it is violated 5/5 on the affected attack and 0/5 on the fixed attack, with
conforming runs clean on it; violations of OTHER requirements in attack cells are reported separately. Both DETECTED
cases meet this on their detector (I1, R6).

## Leftovers / hygiene
No containers or processes left running. All images pulled for this task were removed; the pre-existing
`quay.io/keycloak/keycloak:26.4.0` and `:23.0.3` were kept. The shared Keycloak (`msc-drawer-conformance-keycloak-
keycloak-1`, port 8080) and other agents' containers were not touched; only ports 11800-11849 were used. Admin
passwords, the client secret and the RSA private key were generated per task and kept only in the scratchpad, never
in the repo; `events.jsonl` captures carry redacted codes/assertions (`grep -c eyJ` = 0) and claims only.
