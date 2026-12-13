# concrete5 - GHSA-w8fp-3gwq-gxpw / CVE-2022-43693 - NOT-DETECTED (by construction: affected emits no state) **

- Advisory (patched-versions field): `concrete5/concrete5` affected `<8.5.10` and `>=9.0.0RC1,<9.1.3`; first patched
  `8.5.10` and `9.1.3`. CSRF: the "out of the box" core OAuth client for the external Concrete authentication
  service omits the `state` parameter (login CSRF / forced-login).
- MSC requirement assigned to this advisory: C2/C3/C7/C22/C23/C26 of `reference-oidc-code-confidential.json`
  (the state echoed by the AS equals the one sent; the callback the Client accepts carries that state; no token
  request / app access for a callback whose state the session did not issue).
- Decisive fact (verified from the fix commit, api.github.com): commit 780df4a5 `Add state parameter to external
  concrete authentication service`. The fix ADDS, only for the ExternalConcrete service
  (`needsStateParameterInAuthUrl()` = true), both the emission of `state` in the authorization URL and its
  verification in `GenericOauth2TypeController` (`requestAccessToken($code, $state)`, catch
  `InvalidAuthorizationStateException`). Before the fix the controller called `requestAccessToken($code)` with no
  state and verified none. The affected release therefore sends NO `state` and validates none.
- Consequence for the detection criterion: the vulnerability IS the absence of the state defense. On the affected
  release no conforming run carries a state: T1 has no `state` and the callback carries none, so C2/C3 are not
  evaluable and C26's premise (a state the session issued) is absent. The affected conforming flow already
  deviates from the state requirement, and a passive checker keyed on the state VALUE cannot separate a benign
  login from a forged callback when neither carries a state. The criterion (the state requirement violated 5/5 on
  the affected attack, 0/5 on the fixed, conforming violating nothing) cannot be met. Same structural situation as
  the C32 precedent (google-oauth-client, PKCE absent) and the wildfly-elytron case in this batch (nonce absent).
- Live run not driven (secondary barrier): the vulnerable client is the ExternalConcrete authentication type,
  whose identity provider is the Concrete community cloud service (community.concretecms.org), a public cloud
  provider that cannot be run locally and is not an allowed registry; the attack callback would be a
  reconstruction (**). No full-CMS deployment was made because the verdict is structurally determined by the
  verified fix fact above, as the brief flags ("affected sends no state").
- Runs: none produced; no raw checker-report.json. Verdict rests on the advisory's own fix commit.

Status: NOT-DETECTED (cause: the advisory's defense, the OAuth state parameter, is absent in every affected
release, so the state requirement C2/C3/C26 cannot discriminate the attack and the affected conforming runs
already deviate). Marked ** (any attack callback would be a reconstruction).
