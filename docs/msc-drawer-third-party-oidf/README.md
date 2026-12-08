# Third-party baseline: OpenID Foundation conformance suite on the known-CVE Clients

Pre-registered 2026-12-08, before any measured run. Results will be reported as obtained, in
`results.md` and `results/`, and these predictions will not be changed afterwards.

## Question

Does the RP test plan of the OpenID Foundation conformance suite (https://gitlab.com/openid/conformance-suite,
MIT) give different verdicts for the affected and the fixed release of the OIDC Client libraries of the
known-CVE evaluation (`../msc-drawer-known-cves/`)?

| Library | Affected | Fixed | Advisory |
|---|---|---|---|
| fastapi-sso | 0.18.0 | 0.19.0 | CVE-2025-14546: `state` not validated at the callback |
| Authlib | 1.6.5 | 1.6.6 | CVE-2025-68158: cache-backed `state` not bound to the browser session |
| python-social-auth (social-auth-core) | 6.1.1 | 6.2.0 | CVE-2026-115910: `nonce` not bound to the browser session |

better-auth (CVE-2026-67335) is left out: it is a Node service whose issuer is configured at build time in our
harness, and adding it is not cheap; it is optional for this comparison.

## Suite

- Release `release-v5.3.5` (revision `246b2c1`, `/api/server` reports version 5.3.5), prebuilt images:
  - `registry.gitlab.com/openid/conformance-suite@sha256:576ad9d6ea4230a6d58623a03c17c74e2ae1438cceec252f8721daa53a705961`
  - `registry.gitlab.com/openid/conformance-suite/nginx@sha256:fd5ae05bf2a8f246f600b16a198dd670051bbad44f0b59d903da6e294e02707d`
  - `mongo:6.0.13` (`sha256:b415b12f638e2685d06c58ab7fb5943577c50fadec6d9340ef67d21aeac72070`)
- `suite/docker-compose.yml` is the suite's `docker-compose-prebuilt.yml` with three local changes: the base
  URL is `https://oidf.localhost:8443` (the default host `localhost.emobix.co.uk` does not resolve on this
  machine and `/etc/hosts` cannot be edited; `*.localhost` resolves to 127.0.0.1), the ports are bound to
  127.0.0.1 only, and nginx serves a certificate for `oidf.localhost` issued by a throw-away local CA (the
  bundled self-signed certificate has CN `localhost` and no SAN, which current TLS stacks reject). The Clients
  trust that CA through `REQUESTS_CA_BUNDLE` / `SSL_CERT_FILE`. Neither the CA nor its key is committed.
  Development mode (no login), as in the suite's own CI.
- Plan: `oidcc-client-basic-certification-test-plan` (Basic RP certification profile), variants
  `client_registration=static_client`, `request_type=plain_http_request`; the plan fixes
  `response_type=code`, `response_mode=default`, `client_auth_type=client_secret_basic` (all three
  libraries use client_secret_basic). `waitTimeoutSeconds=10`. One plan per client and release, with alias
  `<client>-<release>`, so the issuer is `https://oidf.localhost:8443/test/a/<alias>/`.
- Modules: all 14 modules of the plan, in its order: `oidcc-client-test`, `-invalid-iss`, `-missing-sub`,
  `-invalid-aud`, `-missing-iat`, `-kid-absent-single-jwks`, `-kid-absent-multiple-jwks`,
  `-idtoken-sig-rs256`, `-idtoken-sig-none`, `-invalid-sig-rs256`, `-userinfo-invalid-sub`,
  `-nonce-invalid`, `-scope-userinfo-claims`, `-client-secret-basic` (all prefixed `oidcc-client-test`).
- One run per module, client and release. The suite is deterministic for a given Client behaviour (the
  verdict depends only on which requests the Client sends); the Clients are deterministic too.

What the plan tests, read from its source before any run: every module serves one login to one browser.
The negative modules alter the ID Token (issuer, audience, missing `sub` or `iat`, bad signature, a `nonce`
that is the requested one with `1` appended) and pass if the Client does **not** call the UserInfo Endpoint
within `waitTimeoutSeconds` after the token response; the positive ones pass when the Client calls it. No
module of the OIDCC RP plans alters, removes, or replays the `state` (the suite only echoes it if present),
and none involves a second browser session, so neither a state not bound to the session nor a nonce not
bound to the session can be observed; only the FAPI2 RP plans test state, and these Clients do not
implement FAPI2. In this release every RP module (except the two kid-absent ones, which publish their own key set)
also publishes five unusable keys in the issuer's JWK Set (`AddUnusableKeysToServerPublicJwks`, RFC 7517
section 5), among them one with `kty=AKP`.

## Clients

Unmodified library releases, in the virtual environments of `../msc-drawer-known-cves/` (`.venv-*`). A
fresh Client process (and, for Django, a fresh database) per module. `CLIENT_ID=midg-oidf-rp`, a test secret
used only against the local suite. The harness, `oidf_eval.py`, drives the login with plain HTTP (a browser
stand-in that follows the redirects; the suite's authorization endpoint has no login page), waits for the
module to finish, and saves the suite's result (`/api/info`), its log (`/api/log`), and the plan export.

- fastapi-sso: `../msc-drawer-known-cves/clients/fastapi_sso_client.py`, unchanged (endpoints from the
  suite's discovery document). It calls UserInfo after the token request.
- Authlib: `clients/authlib_userinfo_client.py`, the Client of the known-CVE experiment (same cache-backed
  registry) plus a UserInfo call after a login that the library accepts, without which the suite's
  negative modules would pass without any validation. Two configurations:
  - `authlib`: as is. In the set-up test (below) the library rejected the suite's JWK Set
    (`KeyError: 'AKP'` while importing the key set), so the ID Token could not be verified.
  - `authlib-jwksfilter` (secondary, added because of that): the same Client with `JWKS_FILTER=1`, which
    drops from the fetched JWK Set the keys whose `kty` (or EC curve) Authlib cannot import, before the
    library selects the key. The library's ID Token validation is otherwise unchanged.
- social-core: `../msc-drawer-known-cves/clients/social_auth_django/`, unchanged (`OIDC_ENDPOINT` = the
  suite's issuer). It calls UserInfo in its pipeline.

## Set-up test (not measured)

`oidcc-client-test` only, used to get the set-up working: fastapi-sso 0.19.0 `PASSED`; Authlib 1.6.5 as is:
no UserInfo call (`KeyError: 'AKP'`), module left `WAITING` and stopped; `authlib-jwksfilter` 1.6.6
`PASSED`; social-core 6.2.0 `WARNING` (`CheckNonceMaximumLength`: the 64-character nonce exceeds the 43
characters the suite recommends). These runs are not part of the results.

## Predictions

Notation: P = PASSED, W = WARNING, S = SKIPPED, F = FAILED, I = INTERRUPTED (the Client never made the
request that ends a positive module; the harness stops the module after 60 s, and the suite records no
result). Every prediction is the same for the affected and the fixed release of each library, since the
releases differ only in state (fastapi-sso, Authlib) or nonce binding to the session (social-core), which
no module exercises.

| Module | fastapi-sso | authlib | authlib-jwksfilter | social-core |
|---|---|---|---|---|
| oidcc-client-test | P | I | P | W (nonce length) |
| invalid-iss | F | P (vacuous) | P | P |
| missing-sub | F | P (vacuous) | P | P |
| invalid-aud | F | P (vacuous) | P | P |
| missing-iat | F | P (vacuous) | P | P |
| kid-absent-single-jwks | P | P | P | P |
| kid-absent-multiple-jwks | P | P | P | P |
| idtoken-sig-rs256 | P | I | P | P |
| idtoken-sig-none | P | S | S | S |
| invalid-sig-rs256 | S | P (vacuous) | P | P |
| userinfo-invalid-sub | P | I | P | P |
| nonce-invalid | F | P (vacuous) | P | P |
| scope-userinfo-claims | P | I | P | P |
| client-secret-basic | P | I | P | P |

Reasons, from the code of the releases:

- fastapi-sso never parses or validates the ID Token (it keeps it and calls UserInfo), so every module that
  alters the ID Token sees a UserInfo call: F for the claim tests and the nonce test; S for the bad signature
  (the suite skips it in the code flow) and P for `alg=none` (accepted). It sends no `nonce`.
- Authlib as is: importing a key set that contains `kty=AKP` raises, so no ID Token is accepted except in the
  two kid-absent modules (no unusable keys). Negative modules therefore pass without the claim being checked
  ("vacuous"), positive ones are never completed (I), and `alg=none` is skipped.
- authlib-jwksfilter: Authlib checks `iss`, `aud`, the essential claims `sub` and `iat`, the `nonce` it sent,
  and the signature; a token with `alg=none` finds no key (S). For kid-absent-multiple the suite passes either
  outcome.
- social-core checks the signature, `iss`, `aud`, `sub`, `iat`, and that the `nonce` was issued (in 6.1.1 in
  the shared table, in 6.2.0 in the session); the suite's nonce (the issued one with `1` appended) was never
  issued, so both releases reject it. Hence the suite does not separate 6.1.1 from 6.2.0: telling them apart
  needs a valid nonce issued to another session, which the suite does not produce.
- UserInfo `sub` mismatch: the suite cannot see whether the Client rejects the UserInfo response; it passes
  on the UserInfo call.

Overall prediction: for each of the three CVEs, the verdicts of the affected and the fixed release are
identical in all 14 modules (fastapi-sso, Authlib in both configurations, social-core).

Every mismatch with these predictions will be listed and classified in `results.md`.

```
# suite: in suite/, with the CA-signed certificate in certs/ (see docker-compose.yml)
docker compose --env-file env up -d
SUITE_CA=/path/to/ca.crt python oidf_eval.py      # all clients and releases; writes results/<alias>/
```

## Results (after the runs)

`results.md` (table and discussion), `results/<client>-<release>/<module>/` (suite result `info.json`, suite
log `log.json`, harness record `driver.json`, Client log), `results/verdicts.json`. In the exported logs the private parameters of the suite's per-module generated keys are replaced by `REDACTED` (`redact_keys.py`). All 112 module runs
(4 configurations x 2 releases x 14 modules) matched the predictions; for every CVE the affected and the fixed
release received identical verdicts in all 14 modules. Notes on the procedure: `make_results.py` was written
during the runs; it maps a module the suite itself ends as INTERRUPTED with result FAILED to F (the suite's
behaviour on a failing negative module), and I only to modules without any result. The plan export
(`/api/plan/exportJson`) was not saved; the per-module `/api/info` and `/api/log` exports were.

## Addendum: better-auth (pre-registered 2026-12-08, after the runs above and before any measured run of better-auth)

The question, suite, plan, variants, `waitTimeoutSeconds`, client id and secret, harness, and verdict notation are
those above, unchanged. This addendum adds the fourth library that was left out.

| Library | Affected | Fixed | Advisory |
|---|---|---|---|
| better-auth (generic OAuth plugin) | 1.6.1 | 1.6.2 | CVE-2026-67335 / GHSA-wxw3-q3m9-c3jr: with the OAuth state kept in a cookie and PKCE off, the callback does not compare its `state` with the issued one |

Client: the application of the third configuration of the known-CVE harness
(`../msc-drawer-known-cves/better-auth/app-fixed/app.mjs`, README-better-auth.md: `storeStateStrategy: "cookie"`,
`pkce: false`, memory database with its tables, `/` reports whether the browser has a session), run in the
images of that configuration, `msc-ba-fixed:1.6.1` (`sha256:fc1a01ce70f9…`) and `msc-ba-fixed:1.6.2`
(`sha256:269f7c94ca3d…`), which contain `better-auth` at exactly these releases. The file actually run is
`clients/better-auth/app.mjs` (SHA-256 `d5fcc3cde596577b…`), mounted over the image's `app.mjs`; it differs from the
third configuration only in three lines of the provider configuration:

- `discoveryUrl` = the suite's discovery document (`<issuer>.well-known/openid-configuration`, from `OIDC_DISCOVERY`)
  instead of fixed Keycloak endpoints;
- `authentication: "basic"`: the plan requires `client_secret_basic`, and the plugin's default is
  `client_secret_post` (in the set-up test the suite stopped the module at the token request without it);
- scopes `openid profile email` instead of `openid profile`: without an e-mail address better-auth refuses to create
  the user after the UserInfo call (`Unable to get user info`), so no login can complete.

No UserInfo call had to be added: the plugin's `getUserInfo` decodes the ID Token without verifying it
(`decodeJwt`) and calls the UserInfo Endpoint whenever the decoded token lacks `sub` or `email`; the suite's ID Tokens
carry no `email`, so the plugin calls UserInfo after every token response. The container joins the suite's Docker
network (where `oidf.localhost` is the suite's nginx), publishes port 5050 on 127.0.0.1, and trusts the local CA
through `NODE_EXTRA_CA_CERTS`. A fresh container (and memory database) per module. Redirection URI
`http://localhost:5050/api/auth/oauth2/callback/kc`. `oidf_eval.py` has the entry `better-auth` for this; the other
entries are unchanged.

Set-up test (not measured, `oidcc-client-test` only): 1.6.2 with the endpoints from discovery and the default
client authentication: `FAILED` (`ExtractClientCredentialsFromBasicAuthorizationHeader`, no Authorization header);
1.6.2 with `authentication: "basic"` and scopes `openid profile`: `PASSED` (UserInfo called; better-auth then shows
its error page for the missing e-mail); 1.6.1 with the configuration above: `PASSED`, browser on
`Login completed (session for user@example.com)`. These runs are not part of the results.

Predictions (same notation as above), the same for 1.6.1 and 1.6.2: no OIDCC RP module alters or removes the `state`
or uses a second browser session, so the advisory's code path (the comparison 1.6.2 adds) is never exercised. Since
the plugin does not validate the ID Token and calls UserInfo after every token response, the verdicts follow those
of fastapi-sso:

| Module (better-auth) | 1.6.1 | 1.6.2 |
|---|---|---|
| oidcc-client-test | P | P |
| invalid-iss | F | F |
| missing-sub | F | F |
| invalid-aud | F | F |
| missing-iat | F | F |
| kid-absent-single-jwks | P | P |
| kid-absent-multiple-jwks | P | P |
| idtoken-sig-rs256 | P | P |
| idtoken-sig-none | P | P |
| invalid-sig-rs256 | S | S |
| userinfo-invalid-sub | P | P |
| nonce-invalid | F | F |
| scope-userinfo-claims | P | P |
| client-secret-basic | P | P |

Reasons: the claim tests (`iss`, `sub`, `aud`, `iat`) and the nonce test end with a UserInfo call (F; better-auth
sends no `nonce`, and the suite still sets one in the ID Token, as with fastapi-sso); with a bad signature the suite
skips the module once UserInfo is called (S); with `alg=none` the token is decoded and UserInfo is called (P); the
kid-absent modules and the UserInfo `sub` mismatch pass on the UserInfo call. Overall prediction: identical verdicts
for 1.6.1 and 1.6.2 in all 14 modules. Every mismatch will be listed and classified in `results.md`.

```
SUITE_CA=/path/to/ca.crt python oidf_eval.py --only better-auth
```

Results of the addendum (after the runs): `results.md`, `results/better-auth-1_6_1/` and
`results/better-auth-1_6_2/`; all 28 module runs matched the predictions, and 1.6.1 and 1.6.2 received identical verdicts in
all 14 modules. The private key parameters in the exported logs are redacted as above.
