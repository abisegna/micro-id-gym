# tokrest - the six presented-token cases left NOT-RUN by runA1112

Scope: re-examine GHSA-r4v8 (UAA), GHSA-jjhc (litellm), GHSA-xwmw (obot), GHSA-mcgx
(jupyterhub-ltiauthenticator) and the two zitadel JWT-IdP cases (GHSA-g5h5 aud, GHSA-v77h exp),
using the presented-token recipe (tool/RECORDING.md) and the shipped R1-R10b model, pinned Checker
jar e81bdc65 (commit 74edc8e0). Honesty-first: no numbers are reported that were not produced from a
file; where a run was not possible the exact cause is stated.

## Result

No case produced runs in this pass. One is resolved by its advisory text (NOT-VERIFIABLE); the other
five are NOT-RUN, each blocked by a concrete, verified obstacle in this shared environment, not by
choice. Requirement mappings are given so the caller knows each in-scope case and which requirement
would discriminate it, for a future pass with disk headroom and a working host.

| # | Advisory | Product | aff / fix | requirement | reconstruction | status |
|---|---|---|---|---|---|---|
| 49 | GHSA-r4v8-9hgx-vm6m (CVE-2018-11047) | UAA | 4.19.1 / 4.19.2 | R9 (kind) | ** | NOT-RUN (no image + disk; R9 derivation open) |
| 51 | GHSA-jjhc-v7c2-5hh6 (CVE-2026-35030) | litellm | <1.83.0 / 1.83.0 | none | - | NOT-VERIFIABLE (cache-key collision, not an omitted check) |
| 53 | GHSA-xwmw-prc4-v3cr | obot | v0.22.1 / v0.23.0 | R1 (aud) | ** | NOT-RUN (Go build + disk) |
| 54 | GHSA-mcgx-2gcr-p3hp (CVE-2023-25574) | jupyterhub-ltiauthenticator | 1.3.0 / 1.4.0 | R5 (signature) | ** | NOT-RUN (node broken; scope borderline) |
| 55 | GHSA-g5h5-m4hm-xjrr (CVE-2026-55669) | zitadel JWT IdP | <4.11.0;<3.4.11 / 4.15.2;3.4.12 | R1 (aud) | ** | NOT-RUN (zitadel multi-container + disk) |
| 56 | GHSA-v77h-2w3m-94hx (CVE-2026-56665) | zitadel JWT IdP | 4.15.1 / 4.15.2 | R3 (time) | ** | NOT-RUN (as 55; R3 missing-exp open) |

Per-case detail and spec citations in CASE-*.md; environment and blockers in ENV.md.

## Blockers (verified, see ENV.md)
- Disk 14 GiB free, ~2 GiB headroom to the 12 GiB hard stop, falling under concurrent agents.
- node broken on the host (Abort trap: 6) -> no JupyterHub.
- No runnable UAA 4.19.x image; only a Gradle war build, over the disk headroom.
- Shared Docker already runs another agent's zitadel + other workloads; not to be touched.

## Leftovers
Nothing started: no containers, images, realms, processes or ports used. Only text files written
under tokrest/. Pinned jar and venv reused from scratchpad/runA1112 (not created here).
