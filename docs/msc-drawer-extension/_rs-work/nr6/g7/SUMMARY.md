# nr6 g7 - ZITADEL NOT-RUN advisories (summary)

Shipped jar SHA-256: 1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d (git HEAD
frontend/msc-logger-2/msc-logger-2.jar). Shipped model: reference-token-presentation.json with per-deployment values.
5 attack + 5 conforming per release; counts in each RESULTS.md counted from the raw checker-report.json.

| GHSA | CVE | affected / fixed | requirement | verdict |
|---|---|---|---|---|
| GHSA-g5h5-m4hm-xjrr | CVE-2026-55669 | v4.15.1 / v4.15.2 | R1 (aud), R6 | DETECTED (DETECTED-CAVEAT: servedStatus=302 is the JWT-IdP broker's acceptance redirect) |
| GHSA-v77h-2w3m-94hx | CVE-2026-56665 | v4.15.1 / v4.15.2 | R3 (time/exp), R6 | DETECTED (DETECTED-CAVEAT: same servedStatus config) |
| GHSA-wxg7-w2v3-w38g | CVE-2026-56664 | v4.15.1 / v4.15.2 | R3b (iat age, NOT shipped) | NOT-DETECTED (vuln reproduces in HTTP; shipped model has no iat/age requirement) |
| GHSA-vrh8-c9cm-wh8v | CVE-2026-56668 | v4.15.2 / v4.15.3 | R1 (aud ownership), R6 | DETECTED (per decision R1; previously "deployment deferred", now run) |

Notes: g5h5/v77h/wxg7 share one external-JWT-IdP deployment per release; events recorded by the prior nr6g7 agent
with the byte-identical shipped jar were reused and re-checked. vrh8 was re-driven by me on fresh/restarted
deployments because the prior v4.15.2 events were instance-contaminated and the v4.15.3 events were missing. Nothing
left running; all nr6g7 containers/networks removed.
