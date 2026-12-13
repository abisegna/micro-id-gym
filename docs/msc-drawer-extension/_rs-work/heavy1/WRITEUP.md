# heavy1 - four login advisories lnot marked NOT-RUN (heavy infra / interactive)

Tag heavy1. Ports 13050-13099. Reference jar: HEAD copy extracted with
`git show HEAD:frontend/msc-logger-2/msc-logger-2.jar`, SHA-256
`6ae59d5a414ac8348c3591cae71684d1e5e83a1579dfeccac329b3b60c4c9713` (HEAD 637b5188), recorded as `jar_sha256` in
each result.json. Shipped models / Logger / Checker / jar were not modified (Class A). Verdicts come only from the
raw `runs/*/checker-report.json`, aggregated by `summarize.py` (copied from lnot) into `result.json`.
5 attack + 5 conforming per release. Criterion (CRITERION-DECISION.md): the advisory's requirement violated 5/5 on
the affected attack and 0/5 on the fixed attack; conforming violations on other requirements are reported separately.

## doorkeeper-openid_connect GHSA-m6vc-f87m-cc2h / CVE-2026-44476 - DETECTED (I17) **
Gem 1.9.0 (affected) / 1.10.0 (fixed), doorkeeper 5.8.2, Rails 7.1.5.1, sqlite, on official ruby:3.2-slim (built
locally). 1.9.0 DCR hard-codes `confidential: false` yet returns a client_secret; the DCR client redeems its code
with client_id only, no secret -> 200 token (I17 fail 5/5). 1.10.0 makes the client confidential -> 401
invalid_client, no token (I17 pass 5/5). Conforming (redeem with the issued secret) clean 5/5 both releases.
** reconstruction: advisory PoC is client_credentials; here the auth-code flow is used for I17 and marked **.
See doorkeeper/CASE.md, result.json. Commit: see repo log.

## nocodb GHSA-8m7c-hf24-5g47 / CVE-2026-47386 - NOT-DETECTED (race not observed 5/5 through passive logger)
Official images nocodb/nocodb:2026.05.0 (affected) / 2026.05.1 (fixed), single container. Flow driven over HTTP
headless (signup, create public PKCE client, authorize approved=true); only the token exchange(s) recorded.
Requirement I14 (code single-use). Attack = two concurrent exchanges of the same code. Direct (no proxy) the race
double-issues a token 8/8 on affected and 0/8 on fixed (racecheck.py) - vuln and fix are real. Through the MSC
proxy the two concurrent exchanges are serialized in ~2/5 runs, so I14 is violated only 3/5 on the affected attack
(and 0/5 fixed, conforming clean). A barrier-synced raw-socket re-run (runs-barrier/) also gave 3/5. Per the task
rule (NOT-DETECTED if 5/5 not reached) the verdict is NOT-DETECTED; cause is the passive logger's serialization of
the concurrency, not a model gap. See nocodb/CASE.md, result.json.

## zitadel GHSA-xqxv-4jc2-x56x / CVE-2026-55672 - DETECTED (I3b/I3), owned and COMPLETED by live sibling a9rest
Requires PostgreSQL + full zitadel + two clients + login. Live sibling a9rest ran and completed it (official images
v4.15.1 / v4.15.2, PostgreSQL 16; DETECTED on I3b/I3: client B redeems client A's code; affected 200 5/5, fixed 400
invalid_client 5/5). heavy1 did not duplicate a second zitadel+postgres stack on the shared host. Verdict file is
a9rest/result-zitadel.json (sibling's raw runs, not heavy1's). See zitadel/CASE.md.

## backstage GHSA-wqvh-63mv-9w92 / CVE-2026-32235 - NOT-VERIFIABLE (interactive consent / no runnable artifact)
Mechanism verified from fix commit 6042dd0c: `allowedRedirectUriPatterns` matched by raw string, bypassed by URL
userinfo syntax (`http://localhost:3000@attacker.example/callback`); fix normalizes origin+pathname. The code ships
only as an npm plugin inside a full Backstage backend (no standalone runnable release artifact); the experimental
DCR/CIMD features are non-default; and the advisory's effect (code sent to the attacker host, which I1 would catch)
is emitted only after an interactive OAuth consent that cannot be driven headlessly through the passive proxy.
NOT-VERIFIABLE. See backstage/CASE.md.

## Leftovers
None running. Containers msc-heavy1-dk-* and msc-heavy1-noco and the images msc-heavy1-dk:{1.9.0,1.10.0},
msc-heavy1-dk-base, msc-heavy1-dk-base19, nocodb/nocodb:{2026.05.0,2026.05.1} were removed. Pre-existing base images
(ruby:3.2-slim, postgres, zitadel) were kept. The shared Keycloak, port 8765, a9rest's containers and all ports
outside 13050-13099 were untouched. Throw-away keys, gem sources and build caches are in the session scratchpad only.
