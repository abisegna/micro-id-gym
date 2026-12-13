# A2 / GHSA-cjm2-j6cm-6p6m (CVE-2026-3872): redirect_uri bypass via `..;/` in the Keycloak OIDC auth endpoint

Advisory: "Redirect URI validation bypass via ..;/ path traversal in OIDC auth endpoint". Affected
`org.keycloak:keycloak-services` < 26.5.7; first patched 26.5.7 (advisory `first_patched_version`). Fix commit
35a71b00: `RedirectUtils` now treats `..` followed by `;` as parent-folder traversal (the `UNSAFE_PATH_PATTERN` gains a
literal `;`), so a wildcard-registered redirect URI can no longer be escaped with `..;/`.

Verdict: **DETECTED** by I1 of the shipped model `reference-oidc-idp-authz.json` (the AS redirects a code only to a
registered redirect URI). I1 is violated in 5/5 attack runs on the affected release and in 0/5 on the fixed release;
the 10 conforming runs violate nothing. Verdicts read from each run's raw `checker-report.json`.

## Releases
| | image | port | container |
|---|---|---|---|
| affected | `quay.io/keycloak/keycloak:26.5.6` | 11800 | msc-runkc-kc-affected |
| fixed | `quay.io/keycloak/keycloak:26.5.7` | 11801 | msc-runkc-kc-fixed |

Realm `msc-rs-runkc` (created by the driver through the admin API, deleted with the containers). One public client
`web` with standard flow and a **wildcard** redirect URI `http://localhost:11820/allowed/*`; one user `rs-tester`
(password generated per process, never written). Logger proxy: User-Agent on 11810; a catch-all server on 11820
absorbs the callback. The admin password of each container is generated at start and kept only in the environment.

## Attack (the advisory's own condition, PoC not reconstruction)
Authorization-code request with `redirect_uri=http://localhost:11820/allowed/..;/attacker`. The client is registered
with the wildcard `.../allowed/*`; the forged URI textually sits under `/allowed/` so the affected release accepts it
and 302-redirects the code to it, while the browser resolves `..;/` and lands on `/attacker`. The request reaches the
AS over HTTP in the normal flow, so the case is in passive scope. Conforming run: the registered callback
`http://localhost:11820/allowed/cb`.

## Deployment values (filled into the shipped model, `model.json`)
`C1.values = I1.values = ["http://localhost:11820/allowed/cb"]` (the concrete callback the client uses under its
wildcard registration); `I4.values` = the client's default scopes (so the requested `openid` is in scope). No model,
Logger, Checker or jar was changed.

## Cells (5 runs each; from `runs/<cell>/checker-report.json`)
| cell | I1 | C1 | other codes |
|---|---|---|---|
| affected-26.5.6 conforming | pass 5/5 | pass 5/5 | none |
| affected-26.5.6 attack | **fail 5/5** | fail 5/5 | none besides constraint:C1, constraint:I1 |
| fixed-26.5.7 conforming | pass 5/5 | pass 5/5 | none |
| fixed-26.5.7 attack | not evaluable 5/5 | fail 5/5 | missing:T2, unexpected:Error |

I1 is the separating requirement. C1 (`T1.redirect_uri` is a registered URI) fails in **both** attack cells because
the forged `redirect_uri` is the same request on both releases; it does not separate the releases and is reported here
only as a model limit of the attack cells, not as a case failure. On the fixed release the AS refuses the request
(error page, no code redirect): `missing:T2` and `unexpected:Error` are that refusal, i.e. the fix, and appear on the
fixed release only. The conforming runs violate nothing.

## Files
`model.json` (shipped model + deployment values); `runs/<release>-<mode>-<n>/`: `config.json` (Logger config),
`events.jsonl` (the `code` in the Location is redacted; `grep -c eyJ` = 0), `checker-report.json` (raw, capture path
relative to `_rs-work`), `driver-summary.json`. `driver.py`: the recorder and attacker. `results.json`: the table
above. Admin passwords were kept only in the scratchpad, not in the repo.

## Leftovers
Both containers, the realm, and the images `quay.io/keycloak/keycloak:26.5.6` and `:26.5.7` were removed at the end of
the case. Nothing left running.
