# Wider measurement: do unmodified Clients send the token request after an invalid callback?

This experiment measures, on 40 open-source OIDC/OAuth Clients not used before (applications and libraries), whether
after a callback with a forged or removed `state` the Client still sends the token request. Everything runs locally, on
Keycloak 26.4.0, with the harness of the prospective test (Section S3.10). No public or third-party instance is used.
The paper is not changed by this experiment; a text proposal is written separately at the end.

This version replaces the protocol of commit `6493f1aa` (six scenarios, outcome classes A–D, hypotheses M1–M4,
quotas of 20 applications and 20 libraries), after the authors revised the brief on 2026-12-08, before any Client was
installed. The candidate list and the sources of that commit are kept; the selection rules are in `selection.md`.

## Phase 0: selection (`selection.md`)

`selection.md` gives the sources with their dates, the inclusion and exclusion criteria, the order rule, and the exact
version and digest of every candidate. It was committed and pushed before any login.

## Phase 1: predictions, committed and pushed before the first run of MSC Checker

### 1.1 Frozen components

| Item | Value |
|---|---|
| IdP | Keycloak 26.4.0 in Docker, local image `quay.io/keycloak/keycloak:26.4.0`, image id `sha256:1f42cdec8d12937e23b1bc7a2e7c2c6c0dc3ffb377c417a7ff9d0cd4d546057c`, at `127.0.0.1:8080`, realm `msc-study`; one confidential Client registration per Client measured; event types `LOGIN`, `LOGIN_ERROR`, `CODE_TO_TOKEN`, `CODE_TO_TOKEN_ERROR` enabled |
| MSC Logger and MSC Checker | the jar committed at `e7a9100` (MSC Checker 7, the final version), extracted with `git show e7a9100:frontend/msc-logger-2/msc-logger-2.jar` into `frozen/msc-logger-2-e7a9100.jar` (not in git), SHA-256 `ea6bad3f111086b1f379810d52d84ab022a20a77a4f9d074b2259036ba49d6ef`. The harness refuses any other jar. |
| Strict profile | `reference-oidc-code-confidential.json` at `e7a9100` (T1–T5, C1–C7), SHA-256 `e0e6b86bb4e4c8dc384cc5ef32c3bf815f9d65e67064c0dfb00b90066543a6e9`, copied to `frozen/`; per Client, only the registered redirection URI in C1 is replaced, as in S3.10 |
| Relaxed profile | derived from the strict one by the rule of `../msc-drawer-standard-profile/standard_profile_eval.py` (SHA-256 `1804d41d8864579d3b8d99220a94f11964a263ed841df9de09e308d759e208d5`, Section S3.12): `state`, `nonce` and the `Authorization` header not required, everything else unchanged |
| Harness | `../msc-drawer-prospective/evaluation/prospective_eval.py` (SHA-256 `c407bf6d6ce10b8c2d19e8087b8e7cc0be305497b2fd5a26b2c518a81902d85d`), read and adapted as in `../msc-drawer-prospective-gatekeeper-5.2.0-rc2`: every difference (jar, model, list of Clients) is listed in `evaluation/HARNESS.md` before the first run |

### 1.2 Hypotheses (those of Section S3.5, unchanged)

- **H1**: in a conforming login, MSC Checker reports no deviation. Nothing is injected in these runs, so a deviation
  reported here is either a false alarm or a deviation of the application from the profile; each is inspected by hand.
- **H2**: C7 is reported exactly in the runs whose IdP log shows a successful code-to-token exchange after a forged or
  removed `state`.
- **H3**: T4 is reported missing exactly in the runs whose IdP log shows no code-to-token event.

### 1.3 Per Client, from the documentation (`clients/<name>/PREDICTION.md`)

Whether the Client sends `state`, whether it sends `nonce`, where it puts its credentials in the token request (header
or body), each with the reference read (URL, or file and line at the pinned version). Prediction: **no token request
after a forged or removed `state`**. Where the documentation says otherwise, it is written there.

### 1.4 Endpoint List

The Endpoint List of each Client (login path, callback path, and every page of the Client that carries `state` or
`code` in the conforming login) is written before the runs. One conforming trial login per Client is allowed, without
running MSC Checker.

## Phase 2: runs

1. Four scenarios, five runs each: conforming login; forged `state` (`--tamper-state`); removed `state`
   (`--drop-param state`); removed `code` (`--drop-param code`). 40 Clients = 800 runs.
2. The outcome is read from the Keycloak event log (`CODE_TO_TOKEN`, `CODE_TO_TOKEN_ERROR`), independent of MSC Logger
   and of the Client.
3. MSC Checker does not change during the runs. False alarms are recorded, not corrected (`FAULTS.md`). A correction of
   an Endpoint List goes into a separate rerun, declared as later, as in Section S3.12.
4. A run aborted by the harness is repeated once; if it fails again, it is counted as aborted.

## Phase 3: results

1. One row per Client: version; `state`, `nonce` and PKCE sent; token request after a forged and after a removed
   `state` (yes/no; accepted or rejected by the IdP); C7 reported; login completed; items reported in the conforming
   login with the strict and with the relaxed profile.
2. Counts always with their denominator, on the 40 new Clients and on all 55 (with the 15 already tested), kept
   distinct. How many predictions held. The list of excluded candidates.
3. For each Client that continues: "default" is distinguished from "configuration chosen by us", and "login completed"
   from "request rejected by the IdP". "Vulnerability" is not written where the IdP rejected the request.

## Phase 4: reports to the authors of the Clients

1. **Nothing is published**: no issue, comment or advisory.
2. For each Client that continues, a draft for the authors of the paper (`drafts/<name>.md`): version, configuration,
   steps to reproduce locally, trace, and what is **not** claimed. The authors of the paper decide and send, through the
   project's security channel where one exists.

## Constraints

- The paper is not touched; a separate text proposal goes into the report at the end.
- No existing number changes. No invented reference.
- If fewer than 40 candidates meet the criteria, the measurement stops at the number reached, which is declared; the
  criteria are not relaxed after seeing results.

Whatever the outcome, the results are reported as obtained.
