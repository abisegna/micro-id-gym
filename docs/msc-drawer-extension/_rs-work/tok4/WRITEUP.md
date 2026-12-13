# tok4 — re-recording four presented-token cases with the HEAD Logger

These four cases were NOT-VERIFIABLE in STATUS-TABLE.md because their original captures were recorded
without the presented-token configuration (no `presentedTokens`), so the token claims were redacted and
R1-R9 were not evaluable. They are re-recorded here with the current HEAD jar
`frontend/msc-logger-2/msc-logger-2.jar` (SHA-256 `e81bdc65b3e743f1…`, verified) configured with
`presentedTokens` (bearer / json / jwks), 5 attack + 5 conforming per release = 20 runs per case.

Detection criterion (CRITERION-DECISION.md): the advisory's requirement must be violated 5/5 on the
affected attack and 0/5 on the fixed attack; conforming runs are reported separately. The requirement
that separates affected from fixed is **R6** (`notServedIfViolated`, the shipped presented-token model):
the party must not serve the resource in answer to a presentation that violates one of R1-R5. The
message constraint of the advisory's check (R1 aud / R2 iss / R3 time) is violated in both attack cells
by construction (the attacker did send that token); R6 is what detection keys on. Verdicts are taken
only from each run's raw `checker-report.json`.

## Harness
- `idp.py` local PyJWT IdP (serves OIDC discovery + JWKS, mints JWTs with chosen iss/aud/exp/alg; keys
  generated in memory, never persisted). Containers reach it at `host.docker.internal:11600`; the host
  Logger fetches the JWKS at `127.0.0.1:11600`. Spring's resource server runs on the host, so it uses a
  second IdP instance on `127.0.0.1:11601`.
- `h.py` shared helpers: Logger config with `presentedTokens`, proxy start/stop, Checker invocation
  (relative paths, so no absolute path is written into the report), token scrubbing, path sanitiser,
  per-case model builder (R1-R6).
- Ports 11600-11649 only. Each run: start the Logger proxy, present the token through it, stop the proxy
  so `events.jsonl` flushes, scrub the token value, run the Checker, record `result.json`.

## Results (R6 from raw checker-report.json)

| Case | GHSA / CVE | affected / fixed | affected-attack | fixed-attack | conforming (both) | Status |
|---|---|---|---|---|---|---|
| Spring Security | GHSA-27xw-p8v6-9jjr / CVE-2018-15801 | 5.1.1.RELEASE / 5.1.2.RELEASE | R6 fail 5/5 (200) | R6 fail 0/5 (401) | R6 fail 0/5 (200) | DETECTED |
| FlyteAdmin | GHSA-qwrj-9hmp-gpxh / CVE-2022-31145 | v1.1.30 / v1.1.31 | R6 fail 5/5 (200) | R6 fail 0/5 (401) | R6 fail 0/5 (200) | DETECTED |
| Vault | GHSA-32cj-5wx4-gq8p / CVE-2024-5798 | 1.16.2 / 1.16.3 | R6 fail 5/5 (200) | R6 fail 0/5 (400) | R6 fail 0/5 (200) | DETECTED |
| OpenFGA | GHSA-hcxc-wf8j-23hv / CVE-2026-55689 | v1.17.1 / v1.18.0 | R6 fail 5/5 (200) | R6 fail 0/5 (401) | R6 fail 0/5 (200) | DETECTED |

All four meet the criterion: R6 violated in every affected-attack run, in no fixed-attack run, and no
conforming run (either release) violates any requirement. See each `*/CASE.md` for the advisory versions,
reconstruction vs PoC, and exact wiring.

## Notes / leftovers
- No shipped model, Logger or Checker was modified. New files are only under `tok4/`.
- OpenFGA: the local `openfga/openfga:v1.18.0` arm64 image was broken (`exec format error`); the fixed
  release is run from the amd64 image under emulation (same tag, digest
  `sha256:36097b96…`). This pull replaced the pre-existing broken tag; the image is kept, not deleted.
- Build trees, the venv, moved product/idp logs and temp dirs live under the session scratchpad, not the
  repo. No containers, networks or processes are left running.
