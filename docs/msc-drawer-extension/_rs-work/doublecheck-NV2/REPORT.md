# Independent double-check of the open NR6 verdicts (11 NOT-VERIFIABLE, 1 EXCLUDED)

Date: 2026-12-14. Scope: the 12 advisories listed below, status taken from `STATUS-REGEN6.csv`.
Nothing was run (no container, no server, no Logger). The criterion of `CRITERION-DECISION.md` was applied
unchanged. Shipped jar at HEAD 04deec37: SHA-256
`1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d` (same as in the NR6 result files).

Sources read: `nr6/g1..g5/SUMMARY.md` and the per-GHSA `RESULTS.md`; the raw `checker-report.json` and
`events.jsonl` of the UAA runs; the shipped models in `frontend/msc-logger-2/config/`; the Logger source
`frontend/msc-logger-2/src/eu/fbk/msclogger/PresentedToken.java` and `conformance/Checker.java`; and, read-only
on 2026-12-14, api.github.com (advisories, compare, trees), raw.githubusercontent.com, api.nuget.org,
repo.packagist.org, hub.docker.com, ghcr.io (manifest HEAD only).

## Result

| Advisory | Product | Earlier | This check | Changed? |
|---|---|---|---|---|
| GHSA-vvg7-8rmq-92g7 | auth0/wordpress | NOT-VERIFIABLE | NOT-VERIFIABLE | confirmed |
| GHSA-rcm4-jv5g-wccm | zfr-oauth2-server-module | NOT-VERIFIABLE | NOT-VERIFIABLE (a run can only give NOT-DETECTED) | confirmed |
| GHSA-xwmw-prc4-v3cr | obot | NOT-VERIFIABLE | NOT-RUN: a run is needed to decide | **changed** |
| GHSA-4mq7-pvjg-xp2r | ory/oathkeeper | NOT-VERIFIABLE | NOT-RUN: a run is needed to decide | **changed** |
| GHSA-gccq-h3xj-jgvf | pixelfed | NOT-VERIFIABLE | NOT-VERIFIABLE (a run can only give NOT-DETECTED) | confirmed |
| GHSA-rww4-4w9c-7733 | fastmcp | NOT-VERIFIABLE | NOT-VERIFIABLE (a run can only give NOT-DETECTED) | confirmed, reason corrected |
| GHSA-c2jp-c369-7pvx | fastmcp | NOT-VERIFIABLE | NOT-VERIFIABLE (a run can only give NOT-DETECTED) | confirmed |
| GHSA-5h2m-4q8j-pqpj | fastmcp | NOT-VERIFIABLE | NOT-VERIFIABLE (a run can only give NOT-DETECTED) | confirmed, I12/I13 added to the reason |
| GHSA-v436-q368-hvgg | keycloak-core | NOT-VERIFIABLE | NOT-VERIFIABLE (a run can only give NOT-DETECTED) | confirmed |
| GHSA-fr88-w35c-r596 | parse-server | NOT-VERIFIABLE | NOT-VERIFIABLE (a run can only give NOT-DETECTED) | confirmed |
| GHSA-r4v8-9hgx-vm6m | Cloud Foundry UAA | NOT-VERIFIABLE | **NOT-DETECTED** | **changed** |
| GHSA-v9xq-2mvm-x8xc | Duende.IdentityServer | EXCLUDED | EXCLUDED (licence) | confirmed |

Counts: 8 NOT-VERIFIABLE confirmed, 1 NOT-VERIFIABLE -> NOT-DETECTED, 2 NOT-VERIFIABLE -> NOT-RUN, 1 EXCLUDED confirmed.

## Point of method that the author must see

Seven of the confirmed NOT-VERIFIABLE cases (zfr, pixelfed, the three fastmcp, keycloak-core, parse-server) are
not "unknown": the shipped model has no requirement that the attack violates, so a run cannot end in DETECTED.
They stay NOT-VERIFIABLE only because no run exists, and the criterion defines NOT-VERIFIABLE as "no runnable
evidence and the requirement cannot be assessed from the shipped model". The same table already holds the same
situation with a run, labelled NOT-DETECTED: GHSA-wxg7-w2v3-w38g (ZITADEL, no requirement on `iat`),
GHSA-9r5x-wg6m-x2rc and GHSA-cp3q-vrj2-ghhh (Gitea), GHSA-vgj4-345g-jcf8 (Cloudreve). The label of these seven
therefore depends on whether a run was made, not on what the tool can do. If the paper reports NOT-VERIFIABLE as
neutral, it should say that these seven are model limits; to label them NOT-DETECTED a run of each is needed.

## Per advisory

### GHSA-r4v8-9hgx-vm6m (CVE-2018-11047, UAA 4.10.1 / 4.10.2): NOT-DETECTED (changed)

Raw counts, recounted from `nr6/g5/GHSA-r4v8-9hgx-vm6m/runs/<release>/<cell>/<n>/checker-report.json`
(20 files, status `fail` per constraint):

| release | cell | R9 fail | R6 fail | other constraints failing | `presented_token.kind` |
|---|---|---|---|---|---|
| 4.10.1 (affected) | conforming | 5/5 | 5/5 | none | other |
| 4.10.1 (affected) | attack | 5/5 | 5/5 | none | other |
| 4.10.2 (fixed) | conforming | 5/5 | 5/5 | none | other |
| 4.10.2 (fixed) | attack | 5/5 | 0/5 | none | other |

The counts match the earlier report. `events.jsonl` (e.g. `runs/4.10.1/attack/1/events.jsonl`, event 1) records
`presented_token.typ = JWT`, no `token_use`, no `claim_typ`, `kind = other`; `PresentedToken.java` lines 129-142
derive `kind` only from header `typ`, claim `token_use` and claim `typ`, so a UAA access token and a UAA refresh
token both become `other`.

Decision under the criterion:

- It is not NOT-VERIFIABLE. That status needs "no runnable evidence". Here there are 20 runs on the real
  affected and fixed wars, and the advisory's own attack reproduces (200 on 4.10.1, 401 on 4.10.2).
- It is not DETECTED. R6 does show 5/5 on the affected attack and 0/5 on the fixed attack, but the conforming
  runs violate R9 and R6 themselves, 5/5 on both releases. `CRITERION-DECISION.md` puts out of scope only the
  violations that conforming runs report "on other requirements"; here they are on the same requirement that
  would count as the separating one. On the affected release the report of an attack run is identical to the
  report of a conforming run (same codes R9 and R6, same `kind = other`), so the tool does not separate the
  refresh token from the access token; the 5/5 vs 0/5 on R6 follows the HTTP status only.
- So the attack is not separated by any requirement: NOT-DETECTED. This is the same pattern and the same label
  as GHSA-vgj4-345g-jcf8 (Cloudreve, `nr6/g6/GHSA-vgj4-345g-jcf8/RESULTS.md`: R6 separates only through R1/R2,
  which fail in the conforming runs too).
- Model limit to report with it: the Logger does not derive the kind of a UAA 4.x token (no `token_use`, no
  `at+jwt`; the refresh token is marked only by the `-r` suffix of `jti`, which the Logger records as presence).

### GHSA-xwmw-prc4-v3cr (obot v0.22.1 / v0.23.0): NOT-RUN, a run is needed (changed)

- Earlier reason: the wrong-audience token is minted by Obot itself, so it cannot be forged; the chain is
  "request-side, outside the passive scope". No run.
- Check: the advisory text says "Obot's JWT verification validated the issuer but not the audience" and that the
  fix adds "audience validation as a fail-safe". The last step of the chain is a presentation of a token whose
  `aud` is one MCP server to the Obot API. That is what R1 (`presented_token.aud`) with R6 describes, and R1 is
  in the shipped model. The requirement is therefore assessable from the shipped model, and the second condition
  of NOT-VERIFIABLE does not hold.
- Artefacts: `ghcr.io/obot-platform/obot` has both tags (manifest HEAD: `v0.22.1` 200, `v0.23.0` 200).
- That the token cannot be forged is true but not decisive: other cases (Cloudreve, Gitea) obtained the token
  from the product's own flow out of band and then presented it.
- Not verified here: whether the Obot MCP OAuth flow can be driven locally (authentication provider, MCP
  runtime). That is a matter for a run. The outcome is open (DETECTED `**` via R1/R6 is possible). No run was
  started.

### GHSA-4mq7-pvjg-xp2r (CVE-2026-33496, oathkeeper): NOT-RUN, a run is needed (changed)

- Earlier reason: (1) the condition is the identity of the introspection server and is in no HTTP message;
  (2) R2 is one global issuer, so the priming request would violate it too.
- Check of (1): on the attack request the token validated by server A is presented at a rule of server B. That
  request is on the wire. If the two servers issue JWT access tokens, the `iss` of the presented token is
  recorded and differs from the issuer trusted at that rule: R2 (`presented_token.iss`), then R6 on the affected
  release (served from the cache) and not on the fixed one (denied).
- Check of (2): the presentation block of the shipped model accepts `paths` (`Checker.java`, comment of
  `presentations`, lines 158-170: "paths (request paths of the protected resource ...; absent = any)"), so the
  check can be limited to the rule of server B with R2 = issuer B; the priming request at rule A is then outside
  it. `paths` and the value of R2 are deployment parameters, set per case in every other run.
- Artefacts: Docker Hub `oryd/oathkeeper` has `v0.40.9` and `v26.2.0` (both 200); api.github.com compare shows
  `v26.2.0` 9 commits ahead of the fix commit 198a2bc82a99 and `v0.40.9` 225 behind it.
- Limits to state if it is run: the attack would be a reconstruction (`**`); it works only if the deployment
  uses JWT access tokens. With opaque tokens every R is "not evaluable" (`Checker.java` line 180) and the result
  would be NOT-DETECTED. The outcome is open. No run was started.

### GHSA-vvg7-8rmq-92g7 (auth0/wordpress 5.4.0 / 5.5.0): NOT-VERIFIABLE (confirmed)

- Re-done from the official repository, not from `evidence.txt`: api.github.com compare `5.4.0...5.5.0` lists 5
  changed files (`.github/workflows/claude-code-review.yml`, `CHANGELOG.md`, `README.md`, `composer.json`,
  `wpAuth0.php`); `composer.json` goes from `auth0/auth0-php ^8.17` to `^8.18`.
- All 32 PHP files of each tag fetched from raw.githubusercontent.com; grep for
  `getBearerToken|processBearerToken|TYPE_ACCESS_TOKEN|TYPE_TOKEN|->decode(|HTTP_AUTHORIZATION|register_rest_route|determine_current_user|rest_authentication_errors|[Bb]earer`:
  no match in either tag.
- The plugin never validates a presented access token, so the advisory's condition has no message in the plugin
  and neither a run nor a requirement can be assessed on it. The SDK flaw itself is GHSA-j2vm-wrq3-f7gf (DETECTED).

### GHSA-rcm4-jv5g-wccm (zfr-oauth2-server-module <0.1.2 / 0.1.2): NOT-VERIFIABLE (confirmed)

- Shipped `reference-token-presentation.json`: constraints R1-R5, R7-R10b, R6; grep for
  `active|introspect|revocation|expires_in`: 0 hits. An opaque token is "not evaluable" for every R
  (`PresentedToken.java` lines 159-162 record only `format = opaque`; `Checker.java` line 180).
- Advisory: "tokens weren't checked for validity/expiration". Packagist lists 0.1.1 and 0.1.2 (dist on GitHub),
  so artefacts exist; the build (2014 Zend Framework 2) was not tried.
- Not checked on a live token: that the zfr token is opaque (taken from the earlier result and from the entity
  class `ZfrOAuth2\Server\Entity\AccessToken` named in the fix commit).
- A run would show no violation in any cell, as for Gitea: it can only give NOT-DETECTED.

### GHSA-gccq-h3xj-jgvf (CVE-2024-25108, pixelfed): NOT-VERIFIABLE (confirmed)

- `PresentedToken.java` line 168 reads the claims `iss, aud, azp, client_id, exp, iat, nbf, scope, token_use`;
  not `scopes`.
- pixelfed `v0.11.10` `composer.json` line 27: `laravel/passport ^11.0`. league/oauth2-server 8.5.4,
  `src/Entities/Traits/AccessTokenTrait.php` line 69: `->withClaim('scopes', $this->getScopes())`. So R8 is not
  evaluable on a Pixelfed token.
- Docker Hub `pixelfed/pixelfed`: tag count 0.
- A run (source build) would follow the Cloudreve pattern (R8 not evaluable): it can only give NOT-DETECTED.

### GHSA-rww4-4w9c-7733 and GHSA-c2jp-c369-7pvx (fastmcp OAuthProxy consent): NOT-VERIFIABLE (confirmed)

- Shipped `reference-oidc-code-confidential-extended.json`: C22 is `precededBy`, "an earlier message of the
  session was exchanged with the AS"; C23 depends on C22; C3 is `T3.state == T1.state`.
- Correction to the earlier reason for rww4: C22 is not a check on `state`. It still does not separate, because
  in the attack the victim's browser opens the upstream authorization URL first, so the callback is preceded by
  an exchange with the AS, and the state it carries is the one of that request (C3 holds).
- For c2jp the victim's browser makes the whole flow at the proxy; the IdP-side models
  (`reference-oidc-idp-authz.json`, `reference-oidc-idp-code.json`) have no requirement on consent (grep
  `consent`: one hit, inside a quotation in a description).
- No shipped requirement covers the consent binding that the fixes add. Reasoning only; a run can only give
  NOT-DETECTED.

### GHSA-5h2m-4q8j-pqpj (CVE-2025-69196, fastmcp): NOT-VERIFIABLE (confirmed)

- Advisory: the proxy ignores `resource` and issues the token with `audience = base_url/mcp`.
- R1 at the benign server passes on the affected release: the stolen token carries exactly the audience of the
  benign server. So the presentation is not separated.
- Not mentioned by the earlier result: `reference-oidc-idp-code.json` has I12 (`T4.resource == T1.resource`,
  RFC 8707) and I13. They do not apply: in the attack the client sends the same `resource` in both requests;
  the defect is the `aud` of the issued token against `resource`, which no shipped requirement compares.
- Reasoning only; a run can only give NOT-DETECTED.

### GHSA-v436-q368-hvgg (CVE-2023-0091, keycloak-core 20.0.2 / 20.0.3): NOT-VERIFIABLE (confirmed)

- Advisory: the revocation check "is not performed in client-registration endpoints".
- Grep of all shipped models for `"active"` or `revok`: one hit, in a quotation of the device-grant model.
  `PresentedToken.java` derives no revocation state. A revoked token and a live token of the same client have
  the same recorded fields, so no shipped requirement separates them.
- Reasoning only; a run can only give NOT-DETECTED.

### GHSA-fr88-w35c-r596 (CVE-2026-30967, parse-server): NOT-VERIFIABLE (confirmed)

- `PresentedToken.java` lines 172-173: `sub`, `nonce`, `jti` recorded as presence only. The 20 events of
  `bc/B1-parse-server/` that carry `presented_token.sub` all have the value `present`.
- The shipped model has no requirement that compares the subject of the token with the claimed `authData.id`.
- Reasoning only; a run can only give NOT-DETECTED.

### GHSA-v9xq-2mvm-x8xc (CVE-2024-49755, Duende.IdentityServer 7.0.0 / 7.0.8): EXCLUDED (confirmed)

Fetched again from the official NuGet registry on 2026-12-14:

- `api.nuget.org/v3-flatcontainer/duende.identityserver/<v>/duende.identityserver.nuspec`, for 7.0.0 and 7.0.8:
  `<requireLicenseAcceptance>true</requireLicenseAcceptance>`, `<license type="file">LICENSE</license>`,
  `<copyright>Duende Software</copyright>`. SHA-256 of the nuspec: 7.0.0 `c065006a...407566`, 7.0.8
  `316b6302...e7b4bb`.
- `LICENSE` inside the official nupkg (225 bytes, same text in both; nupkg SHA-256 7.0.0 `59196821...866a78`,
  7.0.8 `3fe93d12...f656d4`): it states that access to the code means agreement to the terms at
  `https://duendesoftware.com/license`, and nothing else. No open-source licence text or SPDX identifier.
- Same file in the repository at the two commits named by the nuspec (`2f7360ca...`, `f28cac92...`).
- `duendesoftware.com/license` is titled "Duende Software License Agreement"; the site marks other products
  "(Open Source)" and not IdentityServer. The terms of the agreement were not read in full.

The licence claim holds: the package is under the vendor's own licence agreement, not an open-source licence.
The earlier note "nuspec not re-downloaded" in `STATUS-REGEN6.csv` can be dropped.

## Runs that would be needed (none started)

- obot: v0.22.1 / v0.23.0, MCP-audience token presented to the Obot API; R1 and R6.
- oathkeeper: v0.40.9 / v26.2.0, two introspection servers with JWT tokens, cache on; R2 and R6 on the rule of
  the second server.
- Only to turn NOT-VERIFIABLE into NOT-DETECTED: zfr, pixelfed, fastmcp (3), keycloak-core, parse-server.
