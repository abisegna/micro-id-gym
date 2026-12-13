# drive3 — driving the three recheck5 "VECTOR FOUND, NOT-RUN" cases to a verdict

Tag `drive3`. All work under `_rs-work/drive3/`. Reference jar: the PINNED copy of HEAD's
`frontend/msc-logger-2/msc-logger-2.jar` (HEAD 637b5188, SHA-256 `6ae59d5a414ac834...`), extracted with
`git show HEAD:...` and re-verified before every checker batch; its SHA is recorded in every
`checker-report.json` (`jar_sha`). The working-tree jar had been modified by another agent and was not used.
No shipped model / Logger / Checker / jar was changed; `frontend/msc-logger-2` read-only. Ports 12650-12699.
Shared Keycloak, port 8765 and sibling agent dirs untouched. Verdicts come only from raw files; attacks are
** reconstructions built from the upstream fix tests / fix commits, as stated per case.

| case | advisory / CVE | package | affected -> fixed | separating req | status |
|---|---|---|---|---|---|
| 1 | GHSA-m837-g268-mmv7 / CVE-2025-54369 | @node-saml/node-saml | 5.0.1 -> 5.1.0 | — | **NOT-VERIFIABLE** |
| 2 | GHSA-4mxg-3p6v-xgq3 / CVE-2025-54419 | @node-saml/passport-saml | 5.0.1 -> 5.1.0 | — | **NOT-VERIFIABLE** |
| 3 | GHSA-vq6g-g6c7-5f2j / CVE-2026-57175 | social-auth-core | 4.5.4 -> 5.0.0 | **S8** | **DETECTED** |

## Cases 1 & 2 — NOT-VERIFIABLE (`case12-nodesaml/`)

The located vectors (the v5.1.0 fix-test fixtures: "extra unsigned & altered assertion", nested `ds:Object`,
`response.root-resigned-by-attacker...`, `response.root-signed.assertion-unsigned`) were installed from npm
and replayed against both releases offline (the affected cell pinned to the pre-fix `xml-crypto` 6.0.1/6.1.0/
6.1.1). Every vector yields the SAME verdict on 5.0.1 and 5.1.0 (raw log `case12-nodesaml/offline/
vector-replay.log`): the affected release already rejects all of them (its `saml.ts` carries the
multiple-assertion guard and the single-reference/duplicate-ID checks that predate 5.1.0). No located vector
is accepted by 5.0.1 and rejected by 5.1.0, so the 5/5-affected / 0/5-fixed separation cannot be produced; a
standalone PoC that 5.0.1 accepts is not published as a fixture. Reported as a miss of the located vectors,
not a detection. Full detail and the reproducer in `case12-nodesaml/CASE.md`.

## Case 3 — DETECTED via S8 (`case3-socialauth/`)

Full SP-initiated SAML flow: Django + social-auth-app-django SP (social-auth-core 4.5.4 vs 5.0.0), own
python3-saml IdP that emits a Response whose InResponseTo does not match the SP's AuthnRequest, through the
reference MSC Logger proxy. S8 (no app access when S3 violated) fails 5/5 on the affected attack, 0/5 on the
fixed attack, 0/10 conforming. S2/S3 fail on both attack cells (the crafted InResponseTo is in the message
regardless of release) and are reported separately per CRITERION-DECISION.md. Detail in
`case3-socialauth/CASE.md`; raw per-run evidence under `case3-socialauth/runs/`.

## Leftovers

Nothing running. Containers `msc-rs-drive3-{idp,sp}` removed; images `msc-rs-drive3-socialauth:{4.5.4,5.0.0}`
removed. Base images `python:3.12-slim` and `node:24-bookworm` pre-existed and were kept. Build trees,
node_modules and the throwaway test keys live only in the session scratchpad, never in the repo.
