# nd9 — verdicts on nine NOT-DETECTED rows (verdicts only from raw checker-report.json)

Jar used for all Checker runs: the HEAD committed `frontend/msc-logger-2/msc-logger-2.jar`
(SHA-256 prefix e81bdc65, commit 74edc8e0; working tree unmodified). No model, no jar, no
tracked file changed. `verdict.py` recomputes per-cell counts from each run's checker-report.json.

## Resolved from raw runs / release diff (no new runs needed)

### oxia GHSA-fhvp-9hcj-6m33 (CVE-2026-40946) — resource server, access-token aud
In scope: a client presents an access token (Authorization: Bearer / gRPC authorization metadata)
to the Oxia public endpoint acting as resource server; the advisory concerns the `aud` check.
Decision check: diff of tags v0.16.1..v0.16.2 of `oxiad/common/rpc/auth/oidc.go` shows **only two
added comment blocks** (GitHub compare API, 2026-12-13); `SkipClientIDCheck: true` is still set in
both verifiers in 0.16.2. The audience bypass fix (removing SkipClientIDCheck) is NOT in 0.16.2.
Both releases reject the foreign-audience token through the custom `Authenticate()` check.
Raw (backlog/item1-oxia/runs): attackA constraint:R1 5/5 on BOTH 0.16.1 and 0.16.2; conforming
0/5 both. No requirement separates the releases. Status: NOT-DETECTED (no behavioural difference
between the two releases; confirmed by code diff, not only comments were suspected — it IS only
comments).

### samlify GHSA-r683-v43c-6xqv (CVE-2025-47949) — SP, SAML signature wrapping
In scope: SP consumes a signed SAML Response/Assertion delivered through the browser (HTTP-POST);
advisory = signature-wrapping (S22/S23). Raw:
- runs-C (Response signed): attack constraint:S22 5/5 on BOTH 2.9.1 and 2.10.0 → no separation.
- runs-B (Assertion signed): conforming field:T2.ResponseSignature 10/10 (out-of-scope per the
  2026-12-13 criterion decision); attack on 2.9.1 S22 5/5, on 2.10.0 S22+S23+S26 5/5 (more on the
  fixed release) → no requirement is 5/5-affected / 0/5-fixed.
- runs-C-supp-comment (comment injection, NOT the advisory's XSW): S26 5/5 on 2.9.1, 0/5 on 2.10.0
  — separates, but different mechanism and no conforming set; reported separately, not detection.
Status: NOT-DETECTED (advisory's XSW rejected by both releases).

### saml2 / simplesamlphp GHSA-923w-2xv2-7pr8 (CVE-2018-7644) — SP, signature key confusion
In scope: SP consumes a signed SAML assertion; advisory = improper signature verification (S22).
Raw (saml-php/case4): attack constraint:S22 5/5 on BOTH 3.1.2 and 3.1.3; conforming 0/5 both.
The HMAC key-confusion vector is rejected by both releases (xmlseclibs HMAC verify returns bool,
library check fails on 3.1.2; 3.1.3 rejects earlier by algorithm whitelist). The advisory's working
vector was not reproduced. Status: NOT-DETECTED (attack not reproduced; no separation).

### pac4j-oidc GHSA-xhw6-hjc9-679m (CVE-2021-44878) — consuming party, ID Token alg none
In scope: party validates a presented ID Token; advisory = accepts alg none (R4/R6). Raw:
- code-unsigned: attack R4,R5,R6 5/5 on BOTH 5.3.0 and 5.3.1; conforming 0/10 → no separation
  (5.3.1 still serves the alg-none token with allowUnsignedIdTokens=true in the code flow).
- idtoken-unsigned: 5.3.0 attack R4,R5,R6 5/5; 5.3.1 attack R4,R5 5/5 but the application
  **fails closed at start-up** (`TechnicalException: Unsigned ID tokens are not allowed`,
  startup-errors.txt), so no token is served on the fixed release and there is no valid conforming
  comparison. This is the product's own fix, NOT a harness problem — nothing to repair.
Status: NOT-DETECTED (code flow: no separation; id_token flow: fixed release does not run).

## Capture-only rows — Checker run on the EXISTING captures (per the brief)

### GHSA-f5h4-wmp5-xhg6 (CVE-2023-2585) Keycloak device grant — DETECTED
Model `reference-oauth-device-grant.json` (D1), present in the HEAD jar. The folder
passive2/item2-kc-device now carries checker-report.json for all 20 runs (produced 2026-12-13,
after the stale STATUS-TABLE note). Re-checked with the HEAD jar: D1 fail 5/5 on affected-attack
(21.1.1), D1 pass 5/5 on fixed-attack (21.1.2), conforming 0/10. The unexpected:duplicate:* /
missing:T5 / unexpected:Error codes are structural (the dev-b pre-flow and the fixed-release
refusal) and do not separate on D1. Status: DETECTED by D1.

### GHSA-27xw-p8v6-9jjr (CVE-2018-15801) spring-security iss — NOT-VERIFIABLE
### GHSA-qwrj-9hmp-gpxh (CVE-2022-31145) flyteadmin exp — NOT-VERIFIABLE
### GHSA-32cj-5wx4-gq8p (CVE-2024-5798) Vault aud — NOT-VERIFIABLE
All three are in scope (resource server consuming a presented access/ID token; iss / exp / aud).
Model needed = `reference-token-presentation.json` (present). But the existing captures were
recorded with the pre-presented-token Logger (jar 310eed9f): the token is redacted in events.jsonl
with NO decoded claims. Checker on each affected-attack capture returns `missing:presentation` and
R1-R9 all `not evaluable`. Also 1 run per cell. Verdict not computable from the existing captures.
To score them: re-record 5 runs/cell with the presented-token config (`presentedTokens` with the
issuer JWKS; see tool/RECORDING.md). That is a re-run of the container stacks on new ports, not a
check of existing captures, so it is left pending.

### GHSA-hcxc-wf8j-23hv (CVE-2026-55689) OpenFGA aud — NOT-VERIFIABLE
In scope (resource server, access-token aud). No capture exists: the only file is
runs/affected-attack-1/product.log containing `No such container: go2-openfga` (the container never
recorded). No events.jsonl, no checker-report.json. Nothing to check; re-record needed.

## Leftovers
Nothing started, nothing left running. No containers/images/realms created. No tracked file changed.
Only files added: nd9/verdict.py and nd9/WRITEUP.md.
