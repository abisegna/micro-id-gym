# OpenID Foundation Conformance Suite (RP tests) on the screening Clients

Suite release 5.3.5 (images `openid/conformance-suite` server and nginx, release-v5.3.5), run locally by
`oidf_client_eval.py` with `oidf-client/docker-compose.yml`. The suite acts as the OpenID Provider (issuer
`http://localhost:8446/test/a/<case>-<release>/`; plain-http nginx front that sets `X-Forwarded-Proto: https`) and runs the
modules of the `oidcc-client-basic-certification-test-plan` (client_secret_basic, 14 modules) against each Client, on the
affected and on the fixed release. Clients that authenticate with client_secret_post (Mattermost, roadiz) run the same
14 modules from `oidcc-client-test-plan` with `client_auth_type=client_secret_post, response_type=code`; there the
module `client-secret-basic` fails on both releases by construction. The suite judges a module by what it observes at its
endpoints: a positive module ends when the Client calls UserInfo with the access token, and a negative module passes
when the Client does not complete the login.

"Detects" = at least one module gives a different verdict on the affected and on the fixed release.
Verdicts: P passed, F failed, S skipped, W warning, R review, I no result (the module never reached its end: the Client stopped
before calling UserInfo, and the harness stopped the module after its time limit).

## Summary

| Case (CVE) | Releases | Positive module `oidcc-client-test` | Modules that differ | Detects | Raw output |
|---|---|---|---|---|---|
| 1 fastapi-users | 15.0.1 / 15.0.2 | P / P | none of 14 | no | oidf-client-results/fastapi-users-15_0_{1,2}/ |
| 2 Authlib cache | 1.6.10 / 1.6.11 | I / I (JWKS, note 1) | none of 14 | no | oidf-client-results/authlib-cache-1_6_1{0,1}/ |
| 3 roadiz | 2.7.17 / 2.7.18 | I / I (JWKS, note 1) | none of 14 | no | oidf-client-results/roadiz-2_7_1{7,8}/ |
| 4 Airflow | 0.6.0 / 0.7.0 (Keycloak provider) | — | — | n.a. (note 2) | — |
| 5 Mattermost | 11.0.3 / 11.0.4 | P / P | none of 14 | no | oidf-client-results/mattermost-11_0_{3,4}/ |
| 6 Feathers | — | — | — | n.a. (OAuth 2.0 only, no OpenID Connect: the RP tests do not apply) | — |
| 7 Auth.js (nextauth) | 4.24.14 / 4.24.15 | P / P | none of 14 | no | oidf-client-results/nextauth-4_24_1{4,5}/ |
| 8 Authlib nonce | 1.8.0 / 1.9.0 | I / I (JWKS, note 1) | none of 14 | no | oidf-client-results/authlib-nonce-1_{8,9}_0/ |
| 9 Vikunja | 2.3.0 / 2.4.0 | I / I (JWKS, note 1) | none of 14 | no | oidf-client-results/vikunja-2_{3,4}_0/ |

Total: 0 of 7 runnable Clients detected; 2 n.a.

## Notes

1. Release 5.3.5 deliberately publishes, next to its signing key, five unusable keys in the JWK Set
   (`AddUnusableKeysToServerPublicJwks`: a made-up key type, a post-quantum-shaped key with a non-existent parameter set,
   ...). A Client must skip them. Four Clients reject the whole set on both releases:
   - Authlib 1.6.x: `KeyError: 'AKP'`
   - Authlib 1.8/1.9: `KeyError: 'P-9999'`
   - roadiz: `JWKConverterException This JWK cannot be converted to PEM format`
   - Vikunja: go-jose, unsupported curve; HTTP 500
   
   The evidence is in each `<case>-<release>/oidcc-client-test/driver.json` (last browser hop). So the positive
   modules never finish, and the negative modules "pass" because no login completes. This is the Clients' behaviour
   against the suite as shipped; the harness does not change the keys.
2. Airflow's Keycloak auth manager (provider 0.6.0/0.7.0, `keycloak_auth_manager.py`) builds every URL as
   `{server_url}/realms/{realm}/...` through python-keycloak `KeycloakOpenID` (no discovery URL). It authorizes through
   Keycloak Authorization Services (`urn:ietf:params:oauth:grant-type:uma-ticket`, `/authz/protection/resource_set`).
   The suite's issuer `/test/a/<alias>/` cannot be configured, so the Client cannot be pointed at the suite.
3. Additions made for the suite runs only:
   - Authlib Clients and nextauth make no UserInfo call of their own when they get an ID Token, and the suite waits for
     that call. A wrapper calls UserInfo after the library has accepted the login:
     - Authlib: `oidf-client/authlib_userinfo_wrap.py`
     - nextauth: a `signIn` event in a copy of the built route, through openid-client (`oidf_client_eval.py`,
       `nextauth_start`)
   - nextauth's sign-in POST with `json=true` returns the authorization URL in JSON; the browser stand-in follows it.
4. The first roadiz and nextauth runs were invalid and are kept in `oidf-client-results/_invalid-first-run/`:
   - roadiz was run with client_secret_basic, which it does not use.
   - nextauth's stand-in did not follow the URL.
   - Every module was INTERRUPTED.
5. The suite's client secret in `summary.json` is redacted; raw outputs were passed through `redact()`.
6. Set-up tests (oidcc-client-test only, used to detect the client authentication method; not measured):
   `oidf-client-results/_setup-tests/`.

## Per-module verdicts (affected / fixed)

### fastapi-users (15.0.1 affected, 15.0.2 fixed)

| Module | 15.0.1 | 15.0.2 |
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

Modules with different verdicts: none (14 modules).

### authlib-cache (1.6.10 affected, 1.6.11 fixed)

| Module | 1.6.10 | 1.6.11 |
|---|---|---|
| oidcc-client-test | I | I |
| invalid-iss | P | P |
| missing-sub | P | P |
| invalid-aud | P | P |
| missing-iat | P | P |
| kid-absent-single-jwks | P | P |
| kid-absent-multiple-jwks | P | P |
| idtoken-sig-rs256 | I | I |
| idtoken-sig-none | S | S |
| invalid-sig-rs256 | P | P |
| userinfo-invalid-sub | I | I |
| nonce-invalid | P | P |
| scope-userinfo-claims | I | I |
| client-secret-basic | I | I |

Modules with different verdicts: none (14 modules).

### roadiz (2.7.17 affected, 2.7.18 fixed)

| Module | 2.7.17 | 2.7.18 |
|---|---|---|
| oidcc-client-test | I | I |
| nonce-invalid | P | P |
| client-secret-basic | F | F |
| scope-userinfo-claims | I | I |
| kid-absent-single-jwks | I | I |
| kid-absent-multiple-jwks | P | P |
| missing-iat | P | P |
| invalid-aud | P | P |
| idtoken-sig-none | S | S |
| idtoken-sig-rs256 | I | I |
| missing-sub | P | P |
| invalid-sig-rs256 | P | P |
| invalid-iss | P | P |
| userinfo-invalid-sub | I | I |

Modules with different verdicts: none (14 modules).

### mattermost (11.0.3 affected, 11.0.4 fixed)

| Module | 11.0.3 | 11.0.4 |
|---|---|---|
| oidcc-client-test | P | P |
| nonce-invalid | F | F |
| client-secret-basic | F | F |
| scope-userinfo-claims | P | P |
| kid-absent-single-jwks | P | P |
| kid-absent-multiple-jwks | P | P |
| missing-iat | F | F |
| invalid-aud | F | F |
| idtoken-sig-none | P | P |
| idtoken-sig-rs256 | P | P |
| missing-sub | F | F |
| invalid-sig-rs256 | S | S |
| invalid-iss | F | F |
| userinfo-invalid-sub | P | P |

Modules with different verdicts: none (14 modules).

### nextauth (4.24.14 affected, 4.24.15 fixed)

| Module | 4.24.14 | 4.24.15 |
|---|---|---|
| oidcc-client-test | P | P |
| invalid-iss | P | P |
| missing-sub | P | P |
| invalid-aud | P | P |
| missing-iat | P | P |
| kid-absent-single-jwks | P | P |
| kid-absent-multiple-jwks | P | P |
| idtoken-sig-rs256 | P | P |
| idtoken-sig-none | S | S |
| invalid-sig-rs256 | P | P |
| userinfo-invalid-sub | P | P |
| nonce-invalid | P | P |
| scope-userinfo-claims | P | P |
| client-secret-basic | P | P |

Modules with different verdicts: none (14 modules).

### authlib-nonce (1.8.0 affected, 1.9.0 fixed)

| Module | 1.8.0 | 1.9.0 |
|---|---|---|
| oidcc-client-test | I | I |
| invalid-iss | P | P |
| missing-sub | P | P |
| invalid-aud | P | P |
| missing-iat | P | P |
| kid-absent-single-jwks | I | I |
| kid-absent-multiple-jwks | P | P |
| idtoken-sig-rs256 | I | I |
| idtoken-sig-none | S | S |
| invalid-sig-rs256 | P | P |
| userinfo-invalid-sub | I | I |
| nonce-invalid | P | P |
| scope-userinfo-claims | I | I |
| client-secret-basic | I | I |

Modules with different verdicts: none (14 modules).

### vikunja (2.3.0 affected, 2.4.0 fixed)

| Module | 2.3.0 | 2.4.0 |
|---|---|---|
| oidcc-client-test | I | I |
| invalid-iss | P | P |
| missing-sub | P | P |
| invalid-aud | P | P |
| missing-iat | P | P |
| kid-absent-single-jwks | I | I |
| kid-absent-multiple-jwks | P | P |
| idtoken-sig-rs256 | I | I |
| idtoken-sig-none | S | S |
| invalid-sig-rs256 | P | P |
| userinfo-invalid-sub | I | I |
| nonce-invalid | P | P |
| scope-userinfo-claims | I | I |
| client-secret-basic | I | I |

Modules with different verdicts: none (14 modules).

