# betterauth-nonser - better-auth single-use authorization-code race through the opt-in NON-SERIALIZED PROXY MODE

GHSA-7w99-5wm4-3g79 / CVE-2026-53518, reference requirement **I14** (`reference-oidc-idp-code`),
criterion RFC 6749, Section 4.1.2 (a code used more than once MUST be denied). This folder re-runs the
race7w attack with the MSC Logger StandaloneProxy driven in the **opt-in non-serialized proxy mode**
(`--no-serialize`, source commit, candidate jar built in scratch) and, as a control, in the default
proxy mode. The shipped jar in the repository is unchanged.

## What the mode changes

By default the standalone proxy logs each HTTP/1.1 request through the synchronized `Pipeline.process`
before it forwards the request, so a concurrent burst leaves the proxy one request at a time and the
affected AS redeems and deletes the single-use code before the next request is forwarded (race7w:
through the Logger the race is masked). In the non-serialized proxy mode the request is forwarded
without waiting for the pipeline, and its events are handed, in the order the proxy sees the messages,
to one recording thread; the recorded events keep the same schema. The default (no option) is unchanged.

## Method

Same topology, driver and reference model as race7w, only ports, proxy-mode argument and output folder
differ. AS: better-auth with the PostgreSQL adapter (`postgres:16`), legacy `oidcProvider` plugin, one
confidential trusted client, `node:24-bookworm`. Affected `better-auth@1.6.10`, fixed `@1.6.11`.
Attack: sign-up + authorize via the User-Agent listener, then N=20 token requests presenting the SAME
code, each on its own TCP connection to the Client listener, all released together by a barrier.
Conforming: one token request. 5 runs per cell. Candidate jar built from source in scratch, not from
the repo (`build.sh` not used); ports 13975-13999 only; containers `msc-bans-app`, `msc-bans-pg`,
network `msc-bans-net`, removed at the end.

Counts are from the raw `runs/<mode>/<cell>/checker-report.json` (per-constraint `status`) and
`driver-summary.json` (`tokens_issued`). `scripts/count.py` regenerates `counts.json`.

## Per-cell counts (I14 = the separating requirement; 5 runs per cell)

| proxy mode | release | scenario | I14 fail | tokens_issued per run | conforming runs clean |
|---|---|---|---|---|---|
| **default proxy mode (serialized)** | affected 1.6.10 | attack N=20 | **0/5** | 1,1,1,1,1 | - |
| default proxy mode (serialized) | affected 1.6.10 | conforming | 0/5 | 1,1,1,1,1 | 5/5 |
| default proxy mode (serialized) | fixed 1.6.11 | attack N=20 | 0/5 | 1,1,1,1,1 | - |
| default proxy mode (serialized) | fixed 1.6.11 | conforming | 0/5 | 1,1,1,1,1 | 5/5 |
| **non-serialized proxy mode** | affected 1.6.10 | attack N=20 | **4/5** | 1,2,20,4,11 | - |
| **non-serialized proxy mode** | affected 1.6.10 | conforming | 0/5 | 1,1,1,1,1 | 5/5 |
| **non-serialized proxy mode** | fixed 1.6.11 | attack N=20 | **0/5** | 1,1,1,1,1 | - |
| **non-serialized proxy mode** | fixed 1.6.11 | conforming | 0/5 | 1,1,1,1,1 | 5/5 |

No reference constraint other than I14 fails in any cell (`I2b, I3b, I12, I13, I16, I18, I19` are "not
evaluable" in every run: those transitions are not exercised here, same as race7w). The attack runs
additionally carry `unexpected:duplicate:TokenRequest`, `unexpected:duplicate:TokenResponse` and
`unexpected:Error` (the burst's extra requests and their responses) - non-distinguishing model noise,
out of this advisory's scope per `../CRITERION-DECISION.md`.

## Verdict for the non-serialized proxy mode (labelled)

**DETECTED via the NON-SERIALIZED PROXY MODE**, probabilistic at N=20. I14 is the requirement that
separates affected from fixed: in the non-serialized mode it is violated on the affected release and
never on the fixed one, while in the default mode it is never violated on either. This reproduces, now
*through* the Logger, the race7w finding that at the application layer the affected release mints
several tokens for one code and the fix stops it.

The strict 5/5 threshold of `../CRITERION-DECISION.md` was **not** reached in the 5-run batch: the
affected-attack cell is **4/5**, not 5/5. The one miss (run r1) is a timing miss, not a detection
failure: its burst happened to issue a single token (`tokens_issued=1`, elapsed 0.089 s), i.e. the
winning request completed its find-then-delete before any other request read the row, exactly as in
the default mode - so there was no double redemption for the Logger to observe. A supplementary 20-run
affected-attack batch (`runs-supplementary/`, `counts-supplementary.json`) gives **19/20** I14 fails
(1 timing miss, `tokens_issued=1`), confirming the 1-in-several miss rate at N=20 and that the mode
observes the race whenever the race actually occurs. The fixed release never fails I14 and the
conforming runs stay clean, so there are no false positives.

Reading per `../CRITERION-DECISION.md` as written (affected 5/5): **not met at N=20 (4/5)**; the race
is probabilistic and a strict 5/5 would need either a larger N or a wider AS find-then-delete window.
Reading it as "the separating requirement is violated on the affected attack and never on the fixed
attack or the conforming runs": **met** - I14 fails only on affected attack (4/5 here, 19/20 in the
20-run batch), 0/5 fixed attack, 0/5 both conforming.

## Default-mode regression (candidate jar vs shipped jar)

`scripts/regress.py` replays every stored better-auth capture of `_rs-work` (runA9 `ba-*`,
`backlog/item2-betterauth`, `race7w/evidence`: 42 captures, 350 events) through the StandaloneProxy of
both jars in the default mode, and re-runs the Checker on the stored events with both jars. Result:
**42/42 captures identical** - the checker report is byte-identical between the two jars (and equal to
the stored report) and the default-mode event logs are byte-identical after normalising the values
that are random per process (event/exchange ids, timestamps, per-pipeline redaction tags). **No
difference.** The default-mode behaviour is unchanged by the source change.

## Reproduce

Scripts in `scripts/`. `run_ns.py <env.json> <jar> model.json <label> <mode> <N> <default|nonserialized>
<runs dir>` is race7w's `run_full.py` with a proxy-mode argument and configurable ports/output.
`matrix.sh <workdir>` runs the 40-run matrix (workdir in scratch holds `env.json`, `app-aff/`,
`app-fix/` from race7w's `.mjs`/`package-*.json` after `npm ci`, and `candidate.jar`). `count.py <runs>`
produces the per-requirement counts. `model.json` is `reference-oidc-idp-code` with the deployment
parameters of this run filled in (registered redirect URI, the credentialed client, granted scope).
`regress.py` is the default-mode regression. `env.json` (throw-away secrets) is kept out of the repo.

## Leftovers

None. Containers `msc-bans-app`, `msc-bans-pg` and network `msc-bans-net` were removed at the end; no
image was pulled or built (reused `postgres:16`, `node:24-bookworm`). No port outside 13975-13999; port
8080 Keycloak and the webapp/mongo containers untouched. The candidate jar, `node_modules` and env.json
live only in the session scratchpad. The shipped jar `frontend/msc-logger-2/msc-logger-2.jar`
(SHA-256 `378e8b27...`) was not replaced.
