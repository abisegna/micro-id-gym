# Report of the wider measurement (2026-12-09)

Protocol: `PROTOCOL.md`. Selection: `selection.md`. Phase 1 committed before any MSC Checker run (commit `8512b1a7`).
Results: `results/results.md` (one row per Client), `results/results.json`, `results/runs.json` (800 runs, strict and
relaxed profile, H1-H3 per run), `results/earlier-15.md` (the 15 Clients tested before, kept separate).

## Selection

60 candidates examined in order: 40 included, 15 excluded (E1-E4, reasons in `selection.md`), 5 meet the criteria but
cannot be measured with the frozen harness (Spring Security: MSC Logger fault F1; Beszel, BookOrbit, Grimmory,
Hi.Events: the `state` check and the token request start from JavaScript in the browser). The target of 40 was reached.

## Main result (new Clients, Keycloak event log)

- Token request after a forged `state`: **3/40**; after a removed `state`: **3/40** (the same 3), all accepted by the IdP:
  - 21 Nightingale v9.4.0 (application): login completed in 5/5 runs after a forged and 5/5 after a removed `state`;
  - 40 jumbojett/openid-connect-php v1.0.2 (library): code redeemed, then the library rejects the `state`; login not
    completed (0/5, 0/5);
  - 56 openid_connect_client 0.1.6 (library): same order as jumbojett; login not completed (0/5, 0/5); its conforming
    login does not complete either (Ruby 3 defect).
- So: login completed after a forged or removed `state` in **1/40** (Nightingale); token request sent but login refused
  by the Client in 2/40; no token request in 37/40.
- Predictions written before the runs held for **40/40** Clients (37 default, 3 "token request expected").
- Sent in the authorization request: `state` 40/40, nonce 20/40, PKCE 12/40 (2 Clients use PAR; their PKCE is not
  recorded by MSC Logger and is not counted).
- Conforming login completed in all 5 runs: 36/40 (34 Clients 5/5; zerobyte and SparkyFitness 4/5, one run each without
  callback; yii2-authclient and openid_connect_client 0/5, defects of the Client after an accepted token request).

## Hypotheses (800 runs)

- **H3** (T4 missing iff no code-to-token event): 800/800.
- **H2** (C7 iff a successful code-to-token exchange after a forged or removed `state`): 790/800. The 10 misses are all
  the conforming runs of the two PAR Clients (ASP.NET Core OpenIdConnect, OpenIddict): the `state` travels in the
  back-channel PAR request, not in the front-channel authorization request that MSC Checker binds to C7, so C7 is
  reported in a conforming login. False alarm, recorded and not corrected (no rerun).
- **H1** (no deviation in a conforming login, strict profile): 40/200 conforming runs (8/40 Clients). With the relaxed
  profile 33/40 Clients have no item. The strict items are mostly `field:T1.nonce` (no nonce) and
  `field:T4.Authorization`/`malformed:T4` (credentials in the body instead of the Basic header), both choices allowed by
  OIDC Core; this repeats what S3.5 found.

## Other observations (not part of the hypotheses)

- With the `code` removed, 8/40 Clients still send a token request (without a code), rejected by Keycloak: Payara
  security connector, Gatus, go-pkgz/auth, negroni-oauth2, Nightingale, omniauth-oauth2-generic, Jersey OAuth2 client,
  Wakapi.
- 3 Clients (zerobyte, SparkyFitness, Wealthfolio) had runs where the driver saw no callback (timing); recorded as
  observed.

## All Clients (40 new + 15 earlier), kept distinct

Of the 15 earlier Clients, 14 were measured with forged/removed `state` (python-social-auth only with code scenarios).
Token request after a forged `state`, default configuration: 3/40 new, 2/14 earlier (passport-oauth2 1.8.0,
fastapi-sso 0.18.0), plus Gatekeeper 5.1.0 whose token request is rejected by the IdP, and better-auth 1.6.1 only in a
configuration chosen by us (state in a cookie). Total with an accepted token request in the default configuration:
5/54. The earlier vulnerable versions were chosen because of their advisories, so the 5/54 is not a prevalence
estimate; the prevalence estimate is the 3/40 (1/40 with a completed login) on the new sample.

## Phase 4

Drafts in `drafts/` for the 3 Clients that send a token request (Nightingale, jumbojett, openid_connect_client). Not sent;
the authors decide. Only the Nightingale draft describes a completed login after a forged `state`.

## Proposed text for the paper (not applied)

> To check whether the order-of-checks defect is common, we measured 40 further unmodified open-source Clients (applications
> and libraries), selected before any run with fixed criteria, on Keycloak 26.4.0 with the harness of Section 3.10 and
> 4 scenarios x 5 runs each. Predictions and Endpoint Lists were committed before the first MSC Checker run. After a
> forged or removed `state`, 3 of the 40 Clients sent the token request and Keycloak accepted it; in one of them
> (Nightingale 9.4.0) the login completed, in the other two the library rejected the `state` after redeeming the code.
> All 40 predictions held. H3 held in 800/800 runs and H2 in 790/800: the 10 misses are false C7 alarms in the
> conforming runs of the two Clients that use PAR, where the `state` is not in the front-channel request.

Numbers in this proposal come from `results/results.md` and `results/runs.json`.
