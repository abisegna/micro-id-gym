# race7w - better-auth single-use authorization-code race (GHSA-7w99-5wm4-3g79 / CVE-2026-53518, I14)

Verdict: **NOT-DETECTED** through the passive MSC Logger. Measured single-code double-success rate
through the Logger: **0/5** on the affected release (and 0/5 on the fixed release). The vulnerability
is real and was fully reproduced at the application layer **bypassing** the Logger (affected 20/20
tokens per code, fixed 1/1); the passive Logger is the limiting factor (see Cause).

Class A: shipped model, Logger, Checker and jar unchanged. Pinned jar `git show HEAD:frontend/
msc-logger-2/msc-logger-2.jar`, `jar_sha256 = 6ae59d5a414ac8348c3591cae71684d1e5e83a1579dfeccac329b3b60c4c9713`
(HEAD 8a82b729), verified before the batch. Ports 13200-13249 only.

## The flaw (quoted from the advisory)

GHSA-7w99-5wm4-3g79, CVE-2026-53518, `@better-auth/oauth-provider` `>= 1.6.0, < 1.6.11` and
`better-auth < 1.6.11` (legacy `oidc-provider`/`mcp` plugins). Fixed 1.6.11.

> "The OAuth provider's `POST /oauth2/token` endpoint, on the `authorization_code` grant, redeems a
> single-use authorization code through a non-atomic find-then-delete sequence. Two concurrent requests
> with the same `code` value both pass the read step before either delete completes, then both proceed
> to PKCE verification and `createUserTokens`. Each surviving request mints a fresh access token, refresh
> token, and id token. RFC 6749 §4.1.2 requires authorization codes to be single-use; this primitive
> does not enforce that under concurrency."

Fix: an atomic `claim-and-return` primitive ("The first request to arrive takes the row and mints
tokens; concurrent racers observe an empty result and return `invalid_grant`."). Confirmed in the code
path: `oidc-provider/index.mjs` redeems at lines 467 (`findVerificationValue`) .. 476
(`deleteVerificationByIdentifier`) with token minting after — the find-then-delete window.

Requirement under test: I14 (shipped `reference-oidc-idp-code.json`): "an authorization code is redeemed
at most once: no successful token response to a token request that presents a code already redeemed".

## Method (not the method of the previous run)

Previous run runA9 sent two sequential/threaded requests with the in-memory adapter and reached 0/5;
cause given there: Node single-threaded in-memory find-then-delete does not interleave. This run does
NOT repeat that:

1. **Database-backed adapter.** better-auth with a PostgreSQL adapter (`pg` Pool + Kysely,
   `postgres:16` official image), so the find and the delete are real async network round-trips with a
   genuine TOCTOU window. Schema created by better-auth's own `getMigrations()` (no product code
   changed). Legacy `oidcProvider` plugin, one confidential trusted client, `node:24-bookworm`.
2. **Real concurrent burst.** A load driver opens N separate TCP connections, holds them, and releases
   all sends together with a thread barrier (true simultaneous burst, not sequential). N=20.
3. Affected `better-auth@1.6.10`, fixed `better-auth@1.6.11`, pinned in `package-*.json`.

## Concurrency achieved and the measured rates

Direct burst straight to the AS (bypassing the Logger), N=20 released together within sub-ms:

| release | tokens issued for ONE code | runs |
|---|---|---|
| affected 1.6.10 | **20 / 20** | 5/5 |
| fixed 1.6.11 | **1** | 5/5 |

So the non-atomic race is real and massive on the affected release, and the atomic fix stops it. This is
the advisory's exact attack (concurrent `authorization_code` token requests with the same code), proven.

Through the MSC Logger (passive capture in front of the AS), the required path — "the second request
reaches the server over HTTP in the normal flow" — the attack is forwarded by the Logger, and the
measured double-success rate (from raw `evidence/*/checker-report.json`, I14 + `driver-summary.json`
`tokens_issued`) is:

| cell | runs | I14 fail | tokens_issued per run |
|---|---|---|---|
| affected attack (N=20) | 5 | **0/5** | 1,1,1,1,1 |
| affected conforming | 5 | 0/5 | 1,1,1,1,1 |
| fixed attack (N=20) | 5 | 0/5 | 1,1,1,1,1 |
| fixed conforming | 5 | 0/5 | 1,1,1,1,1 |

I14 is violated in 0/5 affected attack runs (criterion needs 5/5), so NOT-DETECTED.

The attack runs additionally carry `unexpected:duplicate:TokenRequest` and `unexpected:Error` (the 19
rejected token requests of the burst). These are on other requirements, non-distinguishing, out of scope
of this advisory's test per CRITERION-DECISION.md, and reported here only as model noise.

## Cause (why the race does not reach the AS through the Logger)

The shipped MSC Logger `StandaloneProxy` forwards each request only after logging it, and the logging
step `Pipeline.process(...)` is `synchronized` (one global lock), called BEFORE the upstream forward
(`StandaloneProxy.java` line 222 then 224). Across a concurrent burst this staggers the forwarded
requests by ~90-130 ms each (measured at the AS: a 20-request burst arrives spread over ~1.8 s, i.e.
serialized, whereas the same burst sent directly arrives within <1 ms). The affected AS redeems and
deletes the code (find->delete window ~1-5 ms on a local DB) long before the Logger forwards the next
request, so single-use is effectively enforced in transit and only one `TokenResponse` ever carries an
`access_token`. Widening the AS find->delete window with injected DB latency (netem 120 ms and 1000 ms)
did not change the outcome through the Logger (still 1 token), because the Logger's per-request
forwarding gap grows with the same latency and the requests still reach the redemption step one at a
time. The direct burst, which the Logger does not mediate, continues to race 20/20 under the same
latencies.

Conclusion: this is a passive conformance logger; its own serialized log-then-forward pipeline removes
the request concurrency that this advisory's attack depends on, so a single-use-code race cannot be
observed through it. This is an honest limitation of the passive measurement for concurrency-only
vulnerabilities, distinct from runA9's in-memory-adapter explanation (here the adapter is a real async
PostgreSQL DB and the race is proven at the AS).

## Reproduce

Scripts in `scripts/`. `run_full.py <env.json> <jar> model.json <label> <mode> <N>` starts the Logger
proxy (UA 13212, CL 13213) in front of the AS at 13200, drives sign-up + authorize via UA and N token
requests via CL (attack: raw sockets released by a barrier; conforming: one). `probe_err.py <N>` is the
direct (no-Logger) burst. `matrix.sh` runs the 20-run matrix. `env.json` holds throw-away secrets and is
kept out of the repo. AS: `auth.mjs`/`server.mjs` (PostgreSQL), `migrate.mjs` creates the schema.

## Leftovers

None. Containers `msc-race7w-app`, `msc-race7w-pg` and network `msc-race7w-net` were removed at the end.
No image pulled or built for this run (reused pre-existing `postgres:16` and `node:24-bookworm`). No
Keycloak / msc-study realm touched; no port outside 13200-13249; `node_modules`, build caches and the jar
copy live only in the session scratchpad.
