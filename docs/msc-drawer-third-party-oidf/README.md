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
