# runA1112 - class A groups A11 (JVM resource servers) and A12 (other token consumers)

Presented-token runs following tool/RECORDING.md and the tok4 precedent: shipped presented-token
model shape (reference-token-presentation.json, R1-R9) built per case with h.write_model, the
presentedTokens Logger config, 5 attack + 5 conforming per release = 20 runs/case. Verdicts taken
ONLY from each run's raw checker-report.json (constraint R6, notServedIfViolated, the discriminator).
No shipped model, Logger or Checker was modified. All attacks are reconstructions from the advisory
text (no published PoCs); marked as such in each CASE.md.

## Checker jar
Pinned copy at scratchpad/runA1112/msc-logger-2-PINNED.jar, SHA-256 e81bdc65b3e743f1... extracted
from git commit 74edc8e0 (frontend/msc-logger-2/msc-logger-2.jar). HEAD later advanced to 637b5188
which bumps the working-tree jar to 6ae59d5a; the whole runA1112 dataset uses e81bdc65 for
consistency, recorded as jar_sha256 (+ jar_commit on the later cases) in every result.json.

## Results (R6 from raw checker-report.json)

| # | Advisory | Product | affected / fixed | aff-attack | fix-attack | conforming | Status |
|---|---|---|---|---|---|---|---|
| 45 | GHSA-q4q2-93pw-qwgf (CVE-2018-1256) | spring-cloud-sso-connector | 2.1.2 / 2.1.3 | R6 5/5 (200) | 0/5 (401) | 0/5 both | DETECTED |
| 46 | GHSA-c3f3-cc42-xr9v (CVE-2026-23552) | camel-keycloak | 4.17.0 / 4.18.0 | R6 5/5 (200) | 0/5 (500) | 0/5 both | DETECTED |
| 47 | GHSA-mqwc-6qwc-v9gq (CVE-2026-46455) | camel-keycloak | 4.18.2 / 4.18.3 | R6 5/5 (200) | 0/5 (500) | 0/5 both | DETECTED |
| 48 | GHSA-qvc3-6q9x-95pj (CVE-2026-53913) | camel-keycloak | 4.18.2 / 4.18.3 | R6 5/5 (200) | 0/5 (500) | 0/5 both | DETECTED |
| 49 | GHSA-r4v8-9hgx-vm6m (CVE-2018-11047) | cloudfoundry-identity-uaa | 4.19.1 / 4.19.2 | - | - | - | NOT-RUN |
| 50 | GHSA-cvc6-q2cp-2xhw (CVE-2026-22748) | spring-security-oauth2-jose | 6.5.9 / 6.5.10 | R6 5/5 (200) | 0/5 (401) | 0/5 both | DETECTED |
| 52 | GHSA-rvq5-wwqv-78pq (CVE-2026-111771) | MCP TypeScript SDK (express+server) | 2.0.1+2.2.0 / 2.0.2+2.3.0 | R6 5/5 (200) | 0/5 (401) | 0/5 both | DETECTED |
| 57 | GHSA-fch4-3c6x-j4gc (CVE-2026-114618) | authlib | 1.8.0 / 1.9.0 | R6 5/5 (200) | 0/5 (400) | 0/5 both | DETECTED |
| 51 | GHSA-jjhc-v7c2-5hh6 (CVE-2026-35030) | litellm | <1.83.0 / 1.83.0 | - | - | - | NOT-RUN (borderline scope) |
| 53 | GHSA-xwmw-prc4-v3cr | obot | v0.22.x / v0.23.0 | - | - | - | NOT-RUN |
| 54 | GHSA-mcgx-2gcr-p3hp (CVE-2023-25574) | jupyterhub-ltiauthenticator | 1.3.0 / 1.4.0 | - | - | - | NOT-RUN |
| 55 | GHSA-g5h5-m4hm-xjrr | zitadel (JWT IdP, aud) | <1.80.0-... / fixed | - | - | - | NOT-RUN |
| 56 | GHSA-v77h-2w3m-94hx (CVE-2026-56665) | zitadel (JWT IdP, exp) | 4.15.1 / 4.15.2 | - | - | - | NOT-RUN |

7 DETECTED (5/6 of A11, 2/7 of A12). See each a1*/CASE.md and a1*/CASE/runs*/ for evidence.

## NOT-RUN causes
- 49 UAA: needs the cloudfoundry-identity-server war in Tomcat with a UAA config + datastore and a
  refresh-token-vs-access-token admin-endpoint harness; not built this pass (effort).
- 51 litellm: the advisory is a userinfo-cache key collision (token[:20] as the cache key), not the
  omission of a signature/audience/expiry check on the presented token; borderline/outside the
  selection condition (see hard/litellm/CASE.md). Left for a scope decision.
- 53 obot, 54 jupyterhub, 55/56 zitadel: each needs a full product deployment (obot API / JupyterHub
  LTI 1.3 launch / ZITADEL multi-container + JWT-IdP configuration) and driver not present in any
  folder; not built this pass (effort). No ready harness exists for them.

## Harness / leftovers
- New files only under runA1112/. h.py and idp.py copied from tok4 and repointed to this run's
  scratch/venv/ports (12250-12299) and the pinned jar; idp.py drops the JWK `key_ops` member (the
  legacy Spring Security OAuth JwkSetConverter mis-parses array members).
- Keycloak for Camel: own container msc-rs-runA1112-kc (quay.io/keycloak/keycloak:26.4.0), removed.
  Build trees, venvs, node_modules, the pinned jar and moved target/ dirs live under
  scratchpad/runA1112/, not the repo. No containers, realms or processes left running. Pre-existing
  images (keycloak, maven:3.8-eclipse-temurin-8) kept.
