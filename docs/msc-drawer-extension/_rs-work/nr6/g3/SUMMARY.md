# nr6 g3 summary (port range 13300-13399, tag nr6g3)

Jar: `git show HEAD:frontend/msc-logger-2/msc-logger-2.jar`, SHA-256
`1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d` (HEAD 9ae472f5). Models used unchanged at HEAD.

| advisory | product | verdict | discriminator | counts (affected attack / fixed attack; conforming) |
|---|---|---|---|---|
| GHSA-9xx5-cv6j-x533 (CVE-2026-41671) | admidio/admidio v5.0.8 / v5.0.9 | DETECTED (DETECTED-CAVEAT) | N2 (reference-oauth-introspection.json) | N2 5/5 on v5.0.8 attack, 0/5 on v5.0.9 attack; conforming 0/5 on both |
| GHSA-4mq7-pvjg-xp2r (CVE-2026-33496) | ory/oathkeeper | NOT-VERIFIABLE | - | advisory condition (cache key confusion by introspection URL) not visible in an HTTP message; no model requirement for it |
| GHSA-gccq-h3xj-jgvf (CVE-2024-25108) | pixelfed/pixelfed | NOT-VERIFIABLE | - | Logger cannot read Passport scopes-array token scope (R8 not evaluable); also no official registry image |

Only GHSA-9xx5 was run (real artefacts from Docker Hub admidio/admidio, 20 runs). The other two are
model-limitation NOT-VERIFIABLE, documented in each RESULTS.md; no containers were started for them.
Cleanup: all nr6g3 containers, the nr6g3-net network, and the admidio/mariadb images pulled for the case were
removed. Nothing left running.
