# oxia2: GHSA-fhvp-9hcj-6m33 (CVE-2026-40946), check of the upstream history (2026-12-13)

**Status: NOT-DETECTED. Cause: no upstream release changes the behaviour the advisory names; there is no fixed
behaviour to compare with.** No run was made in this folder (step 4 of the task); nothing was deployed.

## Advisory (https://api.github.com/advisories/GHSA-fhvp-9hcj-6m33, read 2026-12-13)
- Package `github.com/oxia-db/oxia` (go), vulnerable range `<= 0.16.1`, first patched version `0.16.2`.
- Vulnerable behaviour: "The OIDC authentication provider unconditionally sets `SkipClientIDCheck: true` in the
  `go-oidc` verifier configuration, disabling the standard audience (`aud`) claim validation at the library level.
  This allows tokens issued for unrelated services by the same OIDC issuer to be accepted by Oxia."
- Code path: "In `oxiad/common/rpc/auth/oidc.go`, both `createStaticKeyVerifier()` and `createRemoteVerifier()` set
  `SkipClientIDCheck: true`. While a custom audience check exists in `Authenticate()`, the library-level check [...]
  is completely bypassed."
- Fix described: "Fixed by removing `SkipClientIDCheck: true` and setting the `ClientID` field from the configured
  `AllowedAudiences`."

## Upstream history (clone of https://github.com/oxia-db/oxia, main at 0c81d5fa, all tags and branches)
- The only commit on the path between v0.16.1 and v0.16.2 is `c1aafd0c` "security: fix OIDC audience validation
  bypass (#1024)" (names the GHSA). Its message says "Remove unconditional `SkipClientIDCheck: true` [...] set
  `ClientID` to the first audience [...] Add `firstAudience()` helper". Its diff is 1 file, 8 insertions, 0 deletions:
  two comment blocks ("Note: SkipClientIDCheck is set because go-oidc only supports validating against a single
  ClientID [...] Audience validation is enforced by the custom multi-audience check in Authenticate()").
  Full text: `diffs/commit-c1aafd0c.txt`.
- `git log --all -S'SkipClientIDCheck'` and `-S'firstAudience'` over every ref (all tags, 90+ remote branches):
  no commit removes the flag; `firstAudience` appears in no commit.
- Per release, `oxiad/common/rpc/auth/oidc.go`: occurrences of `SkipClientIDCheck: true` / of `ClientID:`:

  | releases | blob | SkipClientIDCheck: true | ClientID: | change of `oxiad/common/rpc/auth/` (non-test) against the previous row |
  |---|---|---|---|---|
  | v0.16.1 (42be7c29) | 027e4b4d | 2 | 0 | - |
  | v0.16.2 ... v0.16.13 (12 tags) | 73ca326a | 2 | 0 | comments only (+ token redaction in a debug log, f7259d0e) |
  | v0.17.0, v0.17.1 | 9490cc22 | 2 | 0 | copyright year |
  | v0.18.0, v0.18.1-rc1 | ce1c9857 | 2 | 0 | cache of verified tokens (stored only after the audience check passes), interceptor refactor |
  | v0.18.1-rc2, -rc3 | 654880ea | 2 | 0 | error values moved to `errs`; user name from verified claims |
  | main (0c81d5fa) | 6fccab69 | 2 | 0 | dependency bump |

  The audience block of `Authenticate()` (loop over `idToken.Audience` against `allowedAudiences`, else "forbidden
  audience") has the same text in v0.16.1, v0.16.2 and v0.18.0; from v0.18.1-rc2 only the returned error value
  changes. `Validate()` refuses an empty `allowedAudiences` in every one of them. The diffs are in `diffs/`.
- Earlier releases (v0.14.4, v0.15.3, v0.16.0) have the same flag and the same custom check.

## Reading
The decision the advisory describes (a token of the same issuer for another audience is accepted) does not occur in
0.16.1: the custom check of `Authenticate()` runs after `Verify` and refuses it. No later release changes that
decision or the flag. The earlier measurement (`../backlog/item1-oxia/verdicts.txt`, not produced here) agrees:
attack R1 violated 5/5 on 0.16.1 and 5/5 on 0.16.2, token refused in both (grpc-status 16), so the criterion
(5/5 affected, 0/5 fixed) cannot be met with any pair of upstream releases. No 'fixed' build was constructed.

## Not done
- No deployment and no runs in this folder. The release binaries were not compared with the tag sources.
