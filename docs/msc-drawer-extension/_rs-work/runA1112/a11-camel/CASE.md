# A11 / Apache Camel camel-keycloak (KeycloakSecurityPolicy on a platform-http route)

Shared harness: one Camel app (camel-main + camel-platform-http-main + camel-keycloak, Maven
Central), one Keycloak (own container msc-rs-runA1112-kc, quay.io/keycloak/keycloak:26.4.0,
port 12270) with realms realma (configured in the policy) and realmb (foreign), client cli
(public, direct-access-grants), user alice with realm role `user`. Model R1-R6 shipped shape
(reference-token-presentation.json), discriminator R6. All attacks are reconstructions from
the advisory text (not published PoCs). Verdicts from raw checker-report.json (R6).

## 46  GHSA-c3f3-cc42-xr9v (CVE-2026-23552): cross-realm token accepted (iss not validated)
- Versions: affected 4.17.0, fixed 4.18.0. Policy serverUrl=realma, requiredRoles=user.
- Attack: a valid realmb token (iss=realmb). 4.17.0 auto-resolves the signing key by the token
  issuer and does not compare iss to the configured realm -> accepted; 4.18.0 adds validateIssuer.
  Logger trusts both realm JWKS so the signature is valid (R5) and the sole message constraint is
  R2 (iss), matching the advisory. keep=(R2).
- Verdict: affected-attack R6 fail 5/5 (HTTP 200); fixed-attack 0/5 (HTTP 500); conforming 0/5 both
  (HTTP 200). Status: DETECTED.

## 47  GHSA-mqwc-6qwc-v9gq (CVE-2026-46455): expired access token accepted
- Versions: affected 4.18.2, fixed 4.18.3. Policy requiredRoles=user. Attack: a validly signed
  realma token that is expired (client cli-short, accessTokenLifespan 2s, presented after 3.5s).
  4.18.2's TokenVerifier omits IS_ACTIVE so exp is not enforced -> accepted; 4.18.3 enforces it.
  Message constraint R3 (time). keep=(R2,R3,R5).
- Verdict: affected-attack R6 fail 5/5 (HTTP 200); fixed-attack 0/5 (HTTP 500); conforming 0/5 both
  (HTTP 200). Status: DETECTED.

## 48  GHSA-qvc3-6q9x-95pj (CVE-2026-53913): failing open, unverified token accepted
- Versions: affected 4.18.2, fixed 4.18.3. Policy with the default empty requiredRoles /
  requiredPermissions (the documented 'Basic Setup'). Attack: a realmb token (untrusted signature
  under realma, iss=realmb). 4.18.2 runs no crypto verification when roles/permissions are empty
  (failing open) -> accepted; 4.18.3 always verifies. Message constraints R2 (iss) + R5 (signature).
  keep=(R2,R5).
- Verdict: affected-attack R6 fail 5/5 (HTTP 200); fixed-attack 0/5 (HTTP 500); conforming 0/5 both
  (HTTP 200). Status: DETECTED.

Run: venv/bin/python a11-camel/driver.py [46|47|48]  (default runs 47 and 48).
Checker jar: e81bdc65 (commit 74edc8e0), recorded in each result.json.
