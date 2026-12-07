## authentik SAML Source (CVE-2026-94612)

A known vulnerability reproduced on an **unmodified** application acting as a SAML Service Provider, with the
patched release as a control. It is the SAML counterpart of the three OIDC client CVEs (fastapi-sso
CVE-2025-14546, Authlib CVE-2025-68158, python-social-auth CVE-2026-115910): as in those, the vulnerable party
is the **Client** — here the SAML Service Provider that consumes the IdP's response — and not the IdP. The IdP
is the honest, standards-compliant Keycloak 26; its correctness is what exposes the SP's missing check.

authentik is a widely used identity platform. Beyond being an IdP, it can act as a SAML **Service Provider**
through a *SAML Source*, delegating authentication to an upstream IdP. When a SAML Source has
`allow_idp_initiated = True`, releases up to **2026.8.1** accept any assertion that the upstream IdP signed,
without checking that the assertion is addressed to this Source or answers a request this Source sent. An
attacker who can obtain, from the trusted IdP, a signed assertion for the victim (for example a cross-SP or
IdP-initiated assertion) can replay it at the Source's ACS and obtain a session as the victim —
authentication bypass. **2026.8.2** adds the missing binding.

We read the code of both releases before any run (`authentik/sources/saml/processors/response.py`):

- **2026.8.1** `ResponseProcessor.parse()` runs `_verify_request_id()`, `_verify_status()`, `_verify_conditions()`.
  Under `allow_idp_initiated`, `_verify_request_id()` returns after only caching the Response `ID` (a weak
  replay mitigation); it checks neither `InResponseTo` nor that the assertion names this Source.
  `_verify_conditions()` checks `NotBefore`/`NotOnOrAfter` only. Nothing binds the assertion to this SP.
- **2026.8.2** `parse()` additionally runs `_verify_subject_confirmation()` (a `SubjectConfirmationData` must
  name this Source's ACS as `Recipient`), `_verify_destination()` (the Response `Destination` must be this
  Source's ACS), and `_verify_not_seen_before()`. These reject an assertion minted for another SP. The
  `InResponseTo` check inside `_check_subject_confirmation()` stays gated on `not allow_idp_initiated`, so an
  **unsolicited** assertion addressed to this Source is still accepted by 2026.8.2.

| SP | Version | What is ours |
|---|---|---|
| vulnerable | `ghcr.io/goauthentik/server:2026.8.1` | `compose.yml` + `.env`: unmodified authentik, SAML Source `kc` to the local Keycloak 26. Only the configuration is ours; all SAML handling is in the unmodified image. |
| fixed | `ghcr.io/goauthentik/server:2026.8.2` | `compose.82.yml` + `.env.82`: the same configuration (on :9101). |

We use adjacent releases (2026.8.1 and 2026.8.2) so that only the fix differs. The SP is a SAML client of the
local Keycloak 26 (realm `msc-study`); `authentik_setup.py` creates the SAML Source and
`make_authentik_clients.py` registers, through the Keycloak admin API before the runs, the Source as a SAML
client (`sp-a`) and a second SP (`sp-b-foreign`) whose signed assertion the foreign-SP scenario delivers to
authentik.

Frozen before the runs:

- MSC Logger and MSC Checker: `frontend/msc-logger-2`, jar SHA-256 `b188ecdf7171c123…`, unchanged from the
  OIDC known-CVE experiments. No Java was changed; the Checker evaluates the SAML model declaratively.
- Reference model: `reference-saml-authentik.json` (SHA-256 `ba9ce2c91cd4ca88…`). It is the SAML SSO model of
  the evaluation (transitions T1 AuthnRequest, T2 SAMLResponse from the IdP, T3 the Response posted to the ACS,
  T4 the first request to the application; constraints C1–C8), with two SP-specific adjustments: C1's
  registered ACS is authentik's, and RelayState and C7 are dropped because this SP's SP-initiated AuthnRequest
  carries no RelayState (verified from the wire). C2/C3 are the InResponseTo binding, C5/C6 the audience and
  recipient binding, C8 the `absentIfViolated(T4, C3)` rule: no access to the application in a run whose
  Response does not answer the SP's AuthnRequest.
- Logger configuration: `config/saml-authentik.json` (SHA-256 `29107a36490d04a3…`); it labels the SP's SAML
  Source init, its ACS (`/source/saml/kc/acs/`) as T3, and the first authenticated API call
  (`/api/v3/core/users/me/`) as T4, for both ports.
- IdP Keycloak 26.4.0; browser driver `authentik_saml_flow.py` (SHA-256 `49bbbfe4302625d3…`); scenario runner
  `run_scenario.sh` (SHA-256 `95d89d9bbebb5195…`); evaluation `oracle_eval.py` (SHA-256 `7eacfd8669344447…`).
  Image digests: 2026.8.1 `sha256:9d605ed569ff…`, 2026.8.2 `sha256:ff8489a5af4f…`.
- Three scenarios, five runs each, for each release (30 runs).
- Outcome oracle: whether the browser reached the application as the victim (`user=tester` at
  `/api/v3/core/users/me/`, the model's T4), recorded independently of MSC Checker. The driver issues the T4
  request only after the ACS accepted the Response (redirected into the flow), as a browser would.

The three scenarios (the victim session's T1, the ACS delivery and the app access go through the MSC Logger
proxy; the attacker's assertion is minted out of band, directly against Keycloak, and is not part of the
capture):

- `conforming`: a normal SP-initiated login; the Response carries the `InResponseTo`, `Audience` and
  `Recipient` of this session.
- `confusion-foreign-sp`: the assertion confusion of the advisory. The victim session sends authentik's
  AuthnRequest to Keycloak (T1) but does not complete that login; the browser instead posts to authentik's ACS
  a validly signed assertion that Keycloak issued for a **different** SP (`sp-b-foreign`), captured from a
  separate login. Its `Recipient`/`Audience`/`Destination` point to the other SP and its `InResponseTo` is not
  this session's request ID. This is the condition the fix rejects.
- `confusion-unsolicited`: a validly signed assertion that Keycloak issued for authentik's **own** SP but in a
  separate, out-of-band request, so its `Recipient`/`Audience` are correct and only its `InResponseTo` is a
  request ID authentik never issued in this session. This isolates the `InResponseTo` binding.

Because in both confusion scenarios the IdP never delivers a Response to the victim's browser (the assertion is
injected), T2 is reported missing and C2/C4/C5/C6 are not evaluable there; the browser-visible binding that
remains evaluable is C3 (and C8).

The set-up was tested with one login per scenario per release. No report of MSC Checker on the measured runs
was produced before this file was committed and pushed.

Predictions, fixed here from the advisory and the code:

- **P1** (browser outcome): the browser reaches the application (T4, `user=tester`) exactly in the conforming
  runs of both releases, the `confusion-unsolicited` runs of both releases, and the `confusion-foreign-sp` runs
  of **2026.8.1**. In the `confusion-foreign-sp` runs of **2026.8.2** the SP rejects the assertion and the
  browser does not reach the application.
- **P2**: MSC Checker reports C3 (`T3.InResponseTo` ≠ `T1.ID`) in every confusion run, on both releases and
  both variants; conforming runs show no deviation.
- **P3**: MSC Checker reports C8 (access to the application despite C3) exactly in the confusion runs that
  completed the login — both variants on 2026.8.1 and `confusion-unsolicited` on 2026.8.2 — and reports T4
  missing (C8 holds) exactly in the `confusion-foreign-sp` runs of 2026.8.2. Thus C8 **separates the vulnerable
  release from the fix** on the `confusion-foreign-sp` scenario, while C3 flags the `InResponseTo` deviation
  that the patched release still permits under `allow_idp_initiated` in `confusion-unsolicited`.
- **P4**: conforming runs conform (no deviation) on both releases.

## Recorded runs

`runs/<run>/` holds the captured events (`events.jsonl`, with the `SAMLResponse` replaced by a tag after its fields are extracted), the
configuration of the logger (`config.json`), and the log of the browser driver (`browser.log`), which is the oracle.
