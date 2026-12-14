# nr8 — two NR6 NOT-RUN advisories, run to a verdict

The NR6 double-check (`doublecheck-NV2/REPORT.md`) moved two advisories from NOT-VERIFIABLE to NOT-RUN,
stating a run was needed to decide. This folder runs them. Criterion of `CRITERION-DECISION.md` applied
unchanged. Shipped `frontend/msc-logger-2/msc-logger-2.jar` only, SHA-256
`1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d`; shipped
`reference-token-presentation.json`; neither modified. Every count comes from the raw `checker-report.json`,
recounted by `harness/count.py`.

| GHSA (CVE) | product | releases affected/fixed | verdict | separating req | key counts |
|---|---|---|---|---|---|
| GHSA-4mq7-pvjg-xp2r (CVE-2026-33496) | ory/oathkeeper | v0.40.9 / v26.2.0 | **DETECTED** `**` | R2 (iss) + R6 | R6 fail 5/5 affected-attack, 0/5 fixed-attack; conforming clean 5/5 both |
| GHSA-xwmw-prc4-v3cr | obot | v0.22.1 / v0.23.0 | **NOT-RUN** | (would be R1 aud + R6) | server will not boot locally without the host Docker socket; vuln also needs an external auth provider + logged-in victim |

## GHSA-4mq7-pvjg-xp2r — DETECTED `**`

Two `oauth2_introspection` rules with caching, a token validated at server A primed into the cache and then
presented to the rule that introspects at server B. Affected serves it (cache-key confusion), fixed denies it.
The cache-key effect is visible at the HTTP level (B: 200 affected vs 401 fixed), and the wrong issuer is on
the wire in the presented JWT, so R2+R6 separate: R6 fail 5/5 on the affected attack, 0/5 on the fixed attack,
conforming clean on both releases. The access token is a locally signed throwaway-key JWT, so the run is a
reconstruction (`**`). Detail, deployment and raw counts in `GHSA-4mq7-pvjg-xp2r/RESULTS.md` and `counts.txt`.

## GHSA-xwmw-prc4-v3cr — NOT-RUN

The Obot server exits on boot (both releases) because its MCP runtime needs the host Docker daemon socket;
supplying it means mounting `/var/run/docker.sock` into the container. The vulnerability also requires an
external OAuth/OIDC auth provider and a logged-in victim, plus dynamic client registration and a registered
MCP server. This is beyond modest local setup; no run was performed and no host-socket workaround was
attempted. Detail in `GHSA-xwmw-prc4-v3cr/RESULTS.md`.

## Artefacts and cleanup

- `harness/`: `mint.py` (openssl RS256), `mockservers.py` (introspection A/B + upstream), `oathkeeper_run.py`,
  `make_model.py`, `count.py`. No secrets; keys and tokens were kept in the scratchpad only, and each run aborts
  if a token reaches `events.jsonl`.
- `GHSA-4mq7-pvjg-xp2r/`: `config.yaml`, `rules.json`, `deployment.json`, `model.json`, `counts.txt`,
  `runs/<release>/<cell>/<n>/{config.json, events.jsonl, checker-report.json, driver-summary.json}`.
- Nothing left running. Containers (`nr8-ok`, `nr8-obot`), the mock-server process, and the four pulled images
  (obot v0.22.1/v0.23.0, oathkeeper v0.40.9/v26.2.0) were removed. The shared Keycloak on 8080 was untouched.
  Ports used: 13950-13954, 13961, 13970 (all within 13950-13999).
