# nr6 g4 — SUMMARY

Jar (shipped HEAD, used for every run and check): SHA-256
`1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d`
(== `git show HEAD:frontend/msc-logger-2/msc-logger-2.jar`). No model, Logger or jar was modified.
Detection criterion: CRITERION-DECISION.md.

| GHSA | CVE | product | release pair | verdict | key counts |
|---|---|---|---|---|---|
| GHSA-f794-r6xc-hf3v | CVE-2021-41580 | passport-oauth2 | 1.6.0 / 1.6.1 | **DETECTED** (reconstruction **) | C41 fail: affected-attack 5/5, fixed-attack 0/5; conform 0/5 both; C40 precondition fail 5/5 both attack cells |
| GHSA-rww4-4w9c-7733 | CVE-2026-27124 | fastmcp | <3.2.0 / 3.2.0 | **NOT-VERIFIABLE** | violated check = browser/consent binding beyond OAuth `state`; `state` valid in attack so shipped C22/C23 do not separate; no shipped requirement models the consent cookie; proxy is Client+AS (two-role) |
| GHSA-c2jp-c369-7pvx | - | fastmcp | <2.13.0 / 2.13.0 | **NOT-VERIFIABLE** | same flaw as GHSA-rww4-4w9c-7733 on the 2.x line; same reason |
| GHSA-5h2m-4q8j-pqpj | CVE-2025-69196 | fastmcp | <2.14.2 / 2.14.2 | **NOT-VERIFIABLE** | violated check = issued-token `aud` == requested `resource` at the token endpoint (RFC 8707 2.2 SHOULD); no shipped requirement (R1 is presentation-side); would need a Logger change + new requirement, both disallowed |

Nothing left running: containers `nr6g4-c160` and `nr6g4-c161` removed; `node:24-bookworm` and the
Keycloak image were pre-existing and kept; no volumes/networks created. Only passport-oauth2 was run (20 runs).
