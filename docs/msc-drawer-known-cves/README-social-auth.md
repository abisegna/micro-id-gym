## python-social-auth (CVE-2026-115910, GHSA-h2r5-x5m7-3935)

A third known vulnerability reproduced on an unmodified third-party library, with the patched release as a
control, after fastapi-sso (CVE-2025-14546) and Authlib (CVE-2025-68158). Unlike those two, which are
visible in the browser traffic as a mismatching `state`, this one is visible **only in the server-to-server
messages**: it is a flaw in how the Client validates the `nonce` of the ID Token, which travels on the back
channel.

social-auth-core is the engine of python-social-auth, a widely used authentication library for Django and
other Python frameworks. Its generic OpenID Connect backend (`OpenIdConnectAuth`) stores the `nonce` in the
shared `Association` table, not in the user's session, and at the callback accepts any `nonce` found in that
table, without checking that it was issued to the browser that is finishing the login. Releases up to 6.1.1
are affected; 6.2.0 binds the `nonce` to the session. The default configuration of this backend does not use
PKCE (`DEFAULT_USE_PKCE = False`), so the `nonce` is the only binding of the ID Token to the session. We read
the code of both releases before any run: in 6.1.1 `validate_claims` looks the `nonce` up in the shared table
(`get_nonce`, by `server_url` and `handle` only); in 6.2.0 `validate_claims` reads the expected `nonce` from
the session transaction of the browser and rejects a mismatch (`constant_time_compare`), and `auth_params`
stores the `nonce` in that transaction (`_store_session_nonce`).

| Client | Version | What is ours |
|---|---|---|
| vulnerable | `social-auth-core==6.1.1` | `clients/social_auth_django/`: a Django project that uses social-auth as an OIDC Relying Party. The only project code that touches the protocol names the IdP (`proj/backend.py`); all OIDC handling is in the unmodified library. |
| fixed | `social-auth-core==6.2.0` | the same project |

We use adjacent releases (6.1.1 and 6.2.0) so that only the fix differs. The Client is a confidential OIDC
Client of the local Keycloak~26, `msc-rp-django`, registered with the redirect
`http://localhost:5050/complete/oidc-kc/` through the admin API before the runs.

Frozen before the runs:

- MSC Logger and MSC Checker: `frontend/msc-logger-2` at commit `fcaa97d`, unchanged (jar SHA-256 `b188ecdf7171c123…`). No Java was changed; the Checker evaluates the two new constraints declaratively.
- Reference model: `config/reference-oidc-code-confidential-nonce-appaccess.json` (SHA-256 `0ed6c749522004ec…`). It is the nonce model of the evaluation with two additions: a transition T6, the first request to a protected resource of the Client after the login, and a constraint C9, `absentIfViolated T6 C8`, the nonce analogue of C7 (and of C8 of the SAML model): no access to the application in a run whose ID Token carries a `nonce` that the authorization request did not send. C8 was already in the nonce model: the ID Token carries the `nonce` of the authorization request.
- Configuration of Phases 1 and 2: `config/oidc-keycloak-socialauth.json` (SHA-256 `1a05521eae90ba69…`); it labels the access to the application (GET `/me/`) as T6.
- IdP Keycloak 26.4.0; browser driver `../msc-drawer-conformance-apps/app_flow.py` (with `--capture-code` and `--inject-code`, added for this experiment); four scenarios, five runs each, for each release (40 runs).
- Outcome oracle: whether the browser reached the protected resource of the Client (`user=...` at `/me/`), recorded independently of MSC Checker; the Keycloak event log is recorded too but does not separate the releases here (both exchange the code).

The four scenarios:

- `conforming`: a normal login; the ID Token carries the `nonce` the Client sent for this session.
- `nonce-foreign-valid`: the authorization code injection of the advisory. A separate, uncompleted login
  (`--capture-code`) leaves the victim's `nonce` in the shared `Association` table and yields a fresh,
  unredeemed code. The attacker's run keeps its own valid `state` and delivers the callback with the victim's
  code, without authenticating (`--inject-code`). Keycloak returns an ID Token with the victim's `nonce`.
  This is the login-after-injection condition of the advisory. Because the attacker does not authenticate,
  the run has no AuthResponse (T2 is reported missing in both releases), and the `state` matches (C3 holds):
  the browser-visible checks do not flag the run.
- `code-forged`: the callback carries an authorization code the AS never issued; the exchange fails in both
  releases, so there is no ID Token and no access to the application.
- `code-removed`: the callback carries no code; the exchange cannot happen in either release.

The set-up was tested with `--smoke` (one conforming and one injection login per release). No report of MSC
Checker on the measured runs was produced before this file was committed and pushed.

Predictions, fixed here from the advisory and the code:

- P1: the Client reaches the application (T6, `user=...`) exactly in the conforming runs of both releases and
  in the `nonce-foreign-valid` runs of 6.1.1; read from the browser outcome.
- P2: MSC Checker reports C9 exactly in the runs of 6.1.1 with the foreign valid `nonce`.
- P3: C9 is reported exactly in the runs whose ID Token nonce mismatches the request (C8 violated) and in
  which the Client reached the application.
- In `nonce-foreign-valid` we expect C8 reported in both releases (the ID Token carries the foreign `nonce`
  either way) and C9 only in 6.1.1; in conforming logins we expect no deviation.
