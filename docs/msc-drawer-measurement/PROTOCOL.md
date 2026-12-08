# Wider measurement: what unmodified Clients do after an invalid callback

This experiment extends the prospective test of Section S3.10 (`../msc-drawer-prospective`) to 40 open-source OIDC/OAuth
Clients that were not used before (30 at least). From the server-to-server messages, it measures what each Client does
after an invalid callback. The expected output is a table per Client and aggregate counts. The paper is not changed by this
experiment.

**This file, `CANDIDATES.csv`, `sources/`, and `FAULTS.md` were committed and pushed before any Client was installed.**
No Client of the list has been installed, started or run by us before this commit.

## 0. Frozen components and rules

| Item | Value |
|---|---|
| IdP | Keycloak 26.4.0 in Docker, local image `quay.io/keycloak/keycloak:26.4.0`, image id `sha256:1f42cdec8d12937e23b1bc7a2e7c2c6c0dc3ffb377c417a7ff9d0cd4d546057c`, at `127.0.0.1:8080`, realm `msc-study`; one confidential Client registration per Client measured; event types `LOGIN`, `LOGIN_ERROR`, `CODE_TO_TOKEN`, `CODE_TO_TOKEN_ERROR` enabled |
| MSC Logger and MSC Checker | the jar committed at `e7a9100` (MSC Checker 7, the final version), extracted with `git show e7a9100:frontend/msc-logger-2/msc-logger-2.jar` into `frozen/msc-logger-2-e7a9100.jar` (not in git); SHA-256 `ea6bad3f111086b1f379810d52d84ab022a20a77a4f9d074b2259036ba49d6ef`. The harness refuses any other jar. |
| Reference models (at `e7a9100`, `frontend/msc-logger-2/config/`) | `reference-oidc-code-confidential.json` (T1–T5, C1–C7), SHA-256 `e0e6b86bb4e4c8dc384cc5ef32c3bf815f9d65e67064c0dfb00b90066543a6e9`; `reference-oidc-code-confidential-nonce.json` (adds C8), SHA-256 `f0f37ae0b2cd54f4a391d625d11c7577492af6259bd2141ce6c981d9e4c87d9b`; `reference-oidc-code-confidential-nonce-appaccess.json` (adds T6 and C9), SHA-256 `0ed6c749522004ec5d3b552910d5fcd2d6fa314599b95eeef29f162b0946c48d`. Copied to `frozen/` with these digests. Per Client, only the registered redirection URI in C1 is replaced, as in S3.10. |
| Relaxed profile | derived from the strict model of each run by the rule of `../msc-drawer-standard-profile/standard_profile_eval.py` (SHA-256 `1804d41d8864579d3b8d99220a94f11964a263ed841df9de09e308d759e208d5`, Section S3.12): `state`, `nonce` and the `Authorization` header not required; everything else unchanged |
| Browser-only report | `../msc-drawer-prospective/evaluation/browser_view.py` (SHA-256 `13fba167573842b6510fd2ea88cf2fb96edd2c127948d02b33b0e59941a4b7c1`), applied unchanged |
| Harness | derived from `../msc-drawer-prospective/evaluation/prospective_eval.py` (SHA-256 `c407bf6d6ce10b8c2d19e8087b8e7cc0be305497b2fd5a26b2c518a81902d85d`, the harness of S3.10). The code added for scenarios S5 and S6 and for the outcome classes is written, tested on Clients of the paper (not of this list), committed and pushed before the first run of Phase 3; every difference from the S3.10 harness is listed in `evaluation/HARNESS.md`. |

Rules:

- Only local deployments: Keycloak and the Clients run on this machine, in Docker or as local processes. No test against
  third-party services on the network.
- MSC Checker, models, profiles and labeling rules are frozen. A fault found during the measurement is recorded in
  `FAULTS.md` (date, Client, run, symptom, files) and the measurement goes on; nothing is corrected.
- No invented or estimated number. A Client that does not start, or a run that aborts, is a result and is recorded with
  its reason.
- Nothing is sent to third parties: no issues, comments, advisories or emails. Phase 5 prepares drafts only.

## 1. Selection

### 1.1 Inclusion

A candidate is included if all hold, checked in Phase 2 on the installed release:

1. it is open source and acts as a **confidential Client of the OAuth 2.0 / OIDC Authorization Code Flow** with a
   provider configured by settings (issuer or endpoints, client id, client secret);
2. it is the **latest stable release** at the date of the commit of this file (pre-releases excluded); the version is
   recorded in `CANDIDATES.csv` and pinned by version number or image digest in Phase 2;
3. an **application** starts from its published image or package with settings only (`clients/<name>/`); a
   **library** is used with routing code only (a login route and a callback route, plus a protected page), as for the
   library Clients of Section S3.5 (`../msc-drawer-conformance-clients`); no other code is written.

### 1.2 Exclusion

- The 16 programs already used in the paper, at any version:

  | Program | Version(s) used in the paper |
  |---|---|
  | Gitea | 1.24 |
  | Grafana | 12.0.0 |
  | HedgeDoc | 1.12.3 |
  | oauth2-proxy | 7.9.0 |
  | Vouch Proxy | 0.51.0 |
  | traefik-forward-auth | 2.2.0 |
  | Gatekeeper | 5.1.0, 5.2.0-rc2 |
  | express-openid-connect | 2.20.2 |
  | openid-client | 6.9.1 |
  | passport-oauth2 | 1.8.0 |
  | passport-openidconnect | 0.1.2 |
  | fastapi-sso | 0.18.0, 0.19.0 |
  | Authlib | 1.6.5, 1.6.6 |
  | better-auth | 1.6.1, 1.6.2 |
  | python-social-auth (social-auth-core) | 6.1.1, 6.2.0 |
  | authentik | 2026.8.1, 2026.8.2 |

- Archived or deprecated projects.
- Clients that accept only one specific IdP (e.g. Google-only or Azure-only SDKs).

### 1.3 Sources and order (fixed at the commit of this file)

The exact queries, fetch times (UTC), raw responses and every screening decision are in `sources/`.

- **Applications**: GitHub repository search `topic:self-hosted "OIDC" in:readme`, sorted by stars, descending
  (`sources/apps/apps-query.md`, raw responses in `sources/apps/raw/`, fetched 2026-12-08 21:44 UTC). Repositories are
  screened in rank order by the rules of `sources/apps/apps-query.md`: already used, archived, not an application
  acting as a Client (lists, guides, libraries, identity providers), no generic OIDC login documented, no published
  image or package. The screened list, with the reason for each exclusion and the page read, is
  `sources/apps/apps-screened.csv` (44 repositories screened, 30 eligible). Whether an application is a confidential
  Client (some may sign in from the browser, or make the secret optional) is checked in Phase 2 under 1.1.
- **Libraries**: the most downloaded OIDC/OAuth client packages of PyPI, npm, Go, Maven Central, NuGet, Packagist and
  RubyGems (`sources/libs/libs-query.md`, raw responses in `sources/libs/raw/`, rebuild script in
  `sources/libs/scripts/`). Go and Maven Central publish no download counts: Go is ranked by "Imported by" on
  pkg.go.dev over the union of four searches, Maven Central by the GitHub stars of each artifact's source repository
  (mvnrepository.com returned a bot-challenge page, which was not bypassed). Packages are screened in rank order per
  ecosystem (already used, archived/deprecated, not a client library for the browser login flow, single IdP,
  infrastructure package); the screened list is `sources/libs/libs-screened.csv` (639 packages screened, 38 eligible:
  PyPI 4, npm 6, Go 4, Maven Central 6, NuGet 6, Packagist 6, RubyGems 6).
  A library counts as a client library only if it builds the authorization request, processes the callback including
  the `state` check, and sends the token request: with a library that leaves the `state` check to the caller, the
  routing code would have to implement it, and the measurement would test that code, not the library. Browser-only
  (public-client) libraries are excluded. Near-duplicates (packages that share one core) are kept as ranked. A package
  without a tagged release is pinned to the latest commit of its default branch at the date of this commit.

### 1.4 Quotas

20 applications and 20 libraries. Libraries: at least 5 languages, at most 5 per language (JavaScript and TypeScript
count as one language).

### 1.5 Candidate list

`CANDIDATES.csv` (columns `position, name, type, language, version, source, source_rank, status, reason`) lists 60
candidates: 30 applications, in the order of the screened search, and 30 libraries, in a round-robin over the
ecosystems in the order PyPI, npm, Go, Maven Central, NuGet, Packagist, RubyGems, each round taking the next eligible
package of each ecosystem, skipping an ecosystem when it has no more eligible packages. Candidates are taken in
`position` order within their type until the quota of the type is full. A candidate counts towards its quota when its
trial login (2.2) completes; every candidate that is discarded stays in the file with `status = discarded` and the
reason. A library candidate is skipped (status `skipped`, reason "language cap") if taking it would exceed 5 libraries
in its language.

### 1.6 Scenarios (5 runs each per Client)

| | Scenario | How |
|---|---|---|
| S1 | conforming login | no change |
| S2 | forged `state` in the callback | `--tamper-state` of the S3.10 harness |
| S3 | `state` removed from the callback | `--drop-param state` |
| S4 | `code` removed from the callback | `--drop-param code` |
| S5 | valid `state` of another session of the same Client, with the `code` of the current login | a second browser session of the same Client starts a login and its `state` is taken from its authorization request; the current login's callback is sent with the current `code` and that `state` (the scenario of Authlib, Section S3.11) |
| S6 | ID Token replaced on the wire with that of another login of the same Client and user | the operator of Section S3.6 applied to the token response; only for Clients whose authorization request in the trial login (2.2) carries a `nonce`. Checked with the model with C8, and with the model with T6 and C9 where the Client has a protected page (1.7 D) |

S1–S5 are checked with the strict model with T1–T5 and C1–C7, with the strict profile, the relaxed profile, and the
browser-only report. S6 is checked with the models named above.

### 1.7 Outcome classes, independent of MSC Logger and MSC Checker

| Class | Definition | Source |
|---|---|---|
| A | no token request | no `CODE_TO_TOKEN` or `CODE_TO_TOKEN_ERROR` event of the Client in the run, in the Keycloak event log |
| B | token request sent and rejected by the IdP | at least one `CODE_TO_TOKEN_ERROR` and no `CODE_TO_TOKEN` |
| C | tokens obtained, no application session | a `CODE_TO_TOKEN` event, and the request to the protected page fails |
| D | application session opened | a `CODE_TO_TOKEN` event, and the request to the protected page, with the cookies of the browser driver after the run, succeeds |

The protected page of each Client (path, and the response that counts as success: status and a fixed marker in the
body) is written in `clients/<name>/SETUP.md` after the trial login (2.2), before the first attack run, and is not
changed afterwards. In S6, where the IdP accepts the token request, the class is C or D.

### 1.8 Hypotheses, checked on all runs

- **M1**: C7 is reported exactly in the runs of S2, S3 and S5 in which the IdP log shows a token request (accepted or
  rejected, i.e. a `CODE_TO_TOKEN` or `CODE_TO_TOKEN_ERROR` event).
- **M2**: T4 is reported missing exactly in the runs without a code-to-token event (`CODE_TO_TOKEN` or
  `CODE_TO_TOKEN_ERROR`).
- **M3**: C8 is reported in all S6 runs.
- **M4**: with the relaxed profile, no S1 login is reported.

Each is reported with its numerator and denominator, whatever the outcome.

### 1.9 Endpoint List of each Client

The Endpoint List contains the login path, the callback path, and every page of the Client that carries `state` or
`code` in the conforming login. It is written from the trial login (2.2), from the browser driver's log, and then not
changed.

### 1.10 Stop rule

The measurement is complete when 40 Clients (20 applications and 20 libraries) have completed Phase 3, or when the 60
candidates are exhausted. If fewer than 30 Clients complete, this is reported as such.

## 2. Set-up per Client

1. Install in `CANDIDATES.csv` order, pinned by version number or image digest; settings in `clients/<name>/`, nothing
   else.
2. One conforming trial login per Client, **without MSC Checker and without attack scenarios**, to check the set-up and
   to write the Endpoint List and the protected page (`clients/<name>/SETUP.md`).
3. Before the runs of a Client, commit and push `clients/<name>/PREDICTION.md`: for S2, S3, S5 and S6, the expected
   class (A–D), derived from the documentation or the code, with the reference read (URL and commit or file and line).
   If it cannot be derived: "no prediction".
4. A Client whose trial login does not complete after 2 hours of work is discarded, with the reason, and the next
   candidate is taken.

## 3. Runs

1. Per Client: 6 scenarios × 5 runs (5 × 5 for Clients without `nonce`), HTTP, the harness of S3.10 with the additions
   of `evaluation/HARNESS.md`.
2. Saved per run in `runs/<name>/<scenario>-<n>/`: `events.jsonl`, the browser driver log, the extract of the Keycloak
   event log, the report with the strict profile, the report with the relaxed profile, the browser-only report.
3. A run aborted by the harness is repeated once; if it fails again it stays in the counts as "aborted".

## 4. Analysis (scripts in `evaluation/`, regenerable output)

1. `results.md`: one row per Client and scenario with outcome class, reported codes, prediction, and whether the
   prediction held.
2. Aggregate counts: Clients per class in S2, S3, S5, S6; M1–M4 with numerator and denominator; conforming logins
   reported with the strict and with the relaxed profile.

The rest of Phase 4 and Phase 5 (drafts only, never sent) follow the authors' brief; they are added to this file in a
separate commit before the first run of Phase 3, and nothing in them changes Sections 0–3.

Whatever the outcome, the results are reported as obtained.
