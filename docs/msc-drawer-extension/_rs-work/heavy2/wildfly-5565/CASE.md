# wildfly-elytron - GHSA-5565-3c98-g6jc / CVE-2024-12369 - NOT-DETECTED (by construction: affected emits no nonce)

- Advisory (patched-versions field): `org.wildfly.security:wildfly-elytron` (and `-http-oidc`) affected
  `>=1.17.0.Final,<2.2.9.Final` and `>=2.3.0.Final,<2.6.2.Final`; first patched `2.2.9.Final` and `2.6.2.Final`.
  OIDC authorization-code injection in the elytron-oidc-client subsystem: an attacker injects a stolen code into
  his own session with the client and obtains the victim's identity (usually via MitM/phishing).
- MSC requirement assigned to this advisory: C8/C9 of `reference-oidc-code-confidential-nonce-appaccess.json`
  (the ID Token must carry the nonce of the authorization request; no app access for an ID Token with a nonce the
  request did not send). This is the OIDC defense against code injection (OIDC Core 3.1.3.7).
- Decisive fact (verified from the fix commit, api.github.com):
  commit 5ac5e6bb, message `[ELY-2887] Add a nonce to OIDC requests for CVE-2024-12369`. The fix ADDS nonce
  generation in `OidcRequestAuthenticator` (the authorization request) and nonce validation in `TokenValidator`/
  `IDToken`. The affected release therefore sends NO `nonce` in its authorization request and validates none in the
  ID Token.
- Consequence for the detection criterion: the vulnerability IS the absence of the nonce defense. On the affected
  release there is no conforming run that carries a nonce: T1 has no `nonce` (a required field of the model) and
  T5.id_token has none, so C8 is not evaluable and the nonce requirement is already deviated in the conforming
  flow of the affected release. A passive checker keyed on the nonce VALUE distinguishes a wrong/foreign nonce,
  not an absent one; it cannot separate a benign login from an injected one when neither carries a nonce. The
  criterion (C8/C9 violated 5/5 on the affected attack, 0/5 on the fixed, conforming violating nothing) cannot be
  met. Identical to the C32 precedent (google-oauth-client CVE-2020-7692, PKCE absent) in NON-RILEVATI.md.
- Runs: none produced. The full WildFly + version-pinned elytron-oidc-client + OIDC IdP + MitM code-injection
  stack was not deployed, because the verdict is structurally determined by the verified fix fact above and the
  brief flags this exact situation ("affected sends no nonce; conforming already deviates; report that"). No raw
  checker-report.json exists for this case; the verdict rests on the advisory's own fix commit, not on a run.

Status: NOT-DETECTED (cause: the advisory's defense, the OIDC nonce, is absent in every affected release, so the
nonce requirement C8/C9 cannot discriminate the attack and the affected conforming runs already deviate).
