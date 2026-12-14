# GHSA-r4v8-9hgx-vm6m (CVE-2018-11047, Cloud Foundry UAA): kind of a presented token from its role at issuance

Date: 2026-12-14. Status: **candidate, waiting for approval**. The shipped jar `frontend/msc-logger-2/msc-logger-2.jar`
(SHA-256 `1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d`) was **not** rebuilt and **not**
replaced. The Logger sources in the tree are unchanged: the change is the file `logger-kind-from-issuance.diff`
of this directory (`git apply` from the repository root). The detection criterion (`../CRITERION-DECISION.md`)
and the reference model are unchanged.

Verdict with the candidate Logger: **DETECTED**, through R6 driven by R9 only (5/5 affected, 0/5 fixed, conforming
runs without any violation). R9 alone does **not** separate the releases: see "Verdict".

## The flaw and the requirement

UAA before 4.10.2 accepts a refresh token where an access token is required (admin endpoints). RFC 6749,
Section 1.5: "Unlike access tokens, refresh tokens are intended for use only with authorization servers and are
never sent to resource servers." In the model this is R9 (`presented_token.kind` in `acceptedKinds`) and its
effect R6 (the resource is not served after a presentation that violates a requirement).

With the shipped Logger the kind is read from the `typ` header (`at+jwt`), the `token_use` claim or the `typ`
claim. The two UAA tokens carry none of them (header `{"alg":"RS256","kid":"k1","typ":"JWT"}`, no `token_use`,
no `typ` claim), so both are recorded `kind=other` and R9 fails in every cell, conforming included
(`../nr6/g5/GHSA-r4v8-9hgx-vm6m/RESULTS.md`).

## The change (`logger-kind-from-issuance.diff`)

Four files, 128 lines added, 13 removed. No change to the Checker and to the models.

- `Pipeline.java`: for every 2xx response of an actor of the deployment whose JSON body has a string
  `access_token`, the Logger remembers the HMAC tag of the values of `access_token` and of `refresh_token` with
  the role `access` or `refresh` (RFC 6749, Section 5.1, defines the two parameters of the token response). The
  values are not kept, only the tags; the table lives with the pipeline, that is one capture, and is bounded
  (4096 entries). A value seen in both roles decides nothing.
- `Pipeline.java`, at a presentation: only if the existing derivation gives no answer (`kind=other`), and the
  presented value has a role in the table, `presented_token.kind` becomes that role.
- `PresentedToken.java`: the existing derivation is unchanged in its result; it now also returns which field
  decided. New field `presented_token.kind_source`: `header typ`, `claim token_use`, `claim typ`, `issuance`,
  or `none`.
- `PresentationTest.java`: 10 new checks (kind_source of the header, kind from `access_token`, from `refresh_token`, R9 and R6 on them, no
  token response, header wins over issuance, value in both roles, error response and non-JSON body, opaque token).
- `README.md`: one paragraph.

What the rule does not use: the `jti` suffix `-r` of UAA, the name of the product, the path of the endpoint, or
any other field of the token. Order of the sources: header and claims first, issuance only when they are silent.

Limits of the rule, stated:
- It needs the token response in the capture. A capture with only the presentation gives `other`, as before.
- An opaque token still has no kind field (R9 not evaluated), as the description of R9 says. Not changed here.
- Only `access_token` and `refresh_token` are read. `id_token` of the same response is not given a role
  (not in the approved scope). The implicit grant (access token in the redirect fragment, RFC 6749,
  Section 4.2.2) is not read either.
- The response is recognised by its form (2xx, JSON, a string `access_token`), not by a configured endpoint.
  `token_type`, which Section 5.1 requires, is not required by the rule.

## Candidate build

Built in a scratch copy of `frontend/msc-logger-2` with the unmodified `build.sh`. Candidate jar SHA-256
`d602ba17f1497c69f2b792097e5b6af9ba6cffde6e49f27165a8c0622ed57583` (kept outside the repository; a rebuild gives
another hash, the jar carries timestamps). The sources of the candidate are byte-identical to HEAD plus the diff.

Tests of `build.sh`:
- Pipeline, SAML, Redirect, HAR, Checker, WS-Fed wctx, State/PKCE, HTTP/2, Grant rule: all pass.
- `PresentationTest`: 36 checks fail, and `build.sh` stops there. **This is not caused by the change**: the
  same 36 checks fail on HEAD without the diff (same list, compared line by line). They fail since commit
  b61cdf9d added R11 (`iat` required) to `reference-token-presentation.json`: the tokens of the test have no
  `iat`. With the model of the commit before, the patched `PresentationTest` passes in full (80 checks, the 10 new
  ones included). The 10 new checks pass with both models. To be fixed apart (the test, not this change).

## New capture (the token response is in the capture)

Deployment as in `nr6/g5`: the wars `cloudfoundry-identity-uaa-4.10.1.war` (affected) and `-4.10.2.war` (fixed)
from Maven Central (SHA-1 checked against the `.sha1` of the repository), each in `tomcat:8.5-jdk8-temurin`,
in-memory HSQLDB, `UAA_CONFIG_YAML` with a throw-away JWT signing key, the client `appclient` (grants password
and refresh_token) and the user `marissa` (scim.read, scim.write, uaa.admin). Ports 13810 (4.10.1), 13811
(4.10.2), proxy listeners 13820 to 13839. Keys, client secret and password were generated for the run and are
not in the repository; the JWKS files of the runs are not committed either.

`harness/driver.py`, one Logger proxy (one capture) per run, all the traffic through the proxy:
1. `POST /uaa/oauth/token`, password grant: the response carries `access_token` and `refresh_token`.
2. `GET /uaa/Users` with `Authorization: Bearer`: the access token (conforming) or the refresh token (attack).

Model of the runs (`runs/<release>/model.json`): the current `reference-token-presentation.json` (with R11) with
`acceptedKinds=["access"]`, R1 `scim`, R2 the issuer of the release. Same settings as `nr6/g5`.

Each run has four events. Example, `runs/4.10.1/attack/1/events.jsonl`: the token response records
`refresh_token = redacted:d5e1d2f1414ac7ee`; the presentation records `presented_token = redacted:d5e1d2f1414ac7ee`,
`presented_token.typ = JWT`, `presented_token.kind = refresh`, `presented_token.kind_source = issuance`.

### Counts (from every `checker-report.json`, `harness/count.py runs`)

Runs in which the requirement is violated, 5 runs per cell, candidate jar:

| release | cell | presented | HTTP | kind / source | R9 | R6 | other requirements |
|---|---|---|---|---|---|---|---|
| 4.10.1 (affected) | conforming | access token | 200 (5/5) | access / issuance (5/5) | 0/5 | 0/5 | none violated |
| 4.10.1 (affected) | attack | refresh token | 200 (5/5) | refresh / issuance (5/5) | **5/5** | **5/5** | none violated |
| 4.10.2 (fixed) | conforming | access token | 200 (5/5) | access / issuance (5/5) | 0/5 | 0/5 | none violated |
| 4.10.2 (fixed) | attack | refresh token | 401 (5/5) | refresh / issuance (5/5) | **5/5** | **0/5** | none violated |

In all 20 runs: R1, R2, R3, R4, R5, R11 pass; R7, R8, R10, R10b not evaluable (not configured).

Control, same harness and same deployment with the shipped jar (not committed, 20 runs): `kind=other` in all the
cells, R9 5/5 in the four cells, R6 5/5 / 5/5 / 5/5 / 0/5 (conforming affected, attack affected, conforming
fixed, attack fixed). So the token response in the capture changes nothing by itself: the difference is the rule.

## Verdict

- Expected by the brief: R9 5/5 on the affected attack and pass on the fixed attack. **Observed: R9 is violated
  5/5 on the attack of both releases.** R9 describes the message (a refresh token is presented), and the
  attacker presents it to the fixed release too; the fixed release refuses it (401).
- The requirement that separates the releases is R6: 5/5 on the affected release, 0/5 on the fixed one. In these
  runs R6 is violated because of R9 and of nothing else (the report says "a presentation that violates [R9]";
  every other requirement passes or is not evaluable).
- Conforming runs: no violation, 10/10, on both releases.

Under the criterion (requirement violated 5/5 on the affected release and 0/5 on the fixed one) with the clause
"R9, or R6 through R9": **DETECTED**, by R6 through R9. This is the same pattern of the three auth0 cases of
`nr6/g1` (R9 5/5 on both releases, R6 5/5 vs 0/5). If the team reads the criterion as "R9 itself must separate",
the verdict is NOT-DETECTED; that reading would apply to those three cases as well.

## Regression

1. Existing UAA captures (`nr6/g5`, 20 runs, presentation only), Checker of the candidate jar with the stored
   models: 20/20 reports equal to the stored ones (same status of every requirement, same violations). The
   counts stay R9 5/5 in the four cells, R6 5/5, 5/5, 5/5, 0/5. As expected: the stored events have no token
   response, and the Checker is not changed.
2. The 961 captures of the running regression (its file list), replayed against the 81 models of the regression
   list, with the shipped jar and with the candidate jar: 81/81 reports byte-identical (961 runs each). **No
   cell changes verdict, conforming or attack.**
3. Limit of 1 and 2, to be clear: a replay runs the Checker on stored events, and the change is in the Logger,
   which acts at capture time. The replay proves that the Checker part of the jar is the same. It cannot show
   what the Logger would record on a new capture. For that, `harness/predict.py` and `harness/r9cells.py` on the
   3182 stored `events.jsonl`:
   - 540 presentations have a kind field: 130 access, 20 id, 390 other.
   - Of the 390 `other`, 20 carry a tag that an earlier event of the same capture recorded as `access_token`:
     the conforming runs of Gitea, `nr6/g6` GHSA-9r5x-wg6m-x2rc (1.26.1, 1.26.2) and GHSA-cp3q-vrj2-ghhh
     (1.26.4, 1.27.0). On a new capture with the candidate they would record `kind=access`, source issuance.
     Their models set no `acceptedKinds`, R9 is not evaluable there: **the field changes, no verdict changes**
     (R6 fails there for R1/R2, as already reported).
   - R9 is evaluated on a `kind=other` token in 50 stored captures: the 20 of UAA, and the attack cells of the
     three auth0 cases of `nr6/g1` (30). Those 30 hold only the presentation, of a token minted by a local
     signer; no token response is in the capture, so the candidate has nothing to correlate. Their conforming
     cells are decided by the header (`at+jwt`) and are not touched by the rule.
   - For the other captures with `other` (R9 not evaluable, or no R9 in the model) a change of the field cannot
     change a verdict.
   No conforming cell is predicted to change verdict. The only cells that change are the UAA ones, in the new
   capture, as intended.

## Open points for the team

1. Approval of the rule, then replacement of the jar (not done here).
2. The reading of the criterion for R9 against R6 (above).
3. `PresentationTest` fails on HEAD since R11 (36 checks), independent of this change.
4. If approved: `STATUS` tables and `nr6/g5` RESULTS still say NOT-DETECTED / NOT-VERIFIABLE for this advisory;
   not edited here.
5. Whether `id_token` of the token response and opaque tokens should get a role by the same rule. Not done.

## Files

- `logger-kind-from-issuance.diff`: the change.
- `harness/driver.py` (capture), `count.py` (counts), `predict.py`, `r9cells.py` (regression, stored captures).
- `runs/<release>/model.json`, `runs/<release>/driver-summary.txt`,
  `runs/<release>/<cell>/<n>/{config.json, events.jsonl, checker-report.json, driver.log, proxy.log}`.

Leftovers: none. The two containers started for the capture were removed; nothing else was stopped. Ports 8080
and 8765 were not used.
