# A11 / spring-cloud-sso-connector GHSA-q4q2-93pw-qwgf (CVE-2018-1256)

- Product: io.pivotal.spring.cloud:spring-cloud-sso-connector (Spring Boot 1.5.9 OAuth2 resource
  server, @EnableResourceServer, JwkTokenStore keyed on the IdP JWKS).
- Versions run: affected 2.1.2.RELEASE, fixed 2.1.3.RELEASE (Maven Central). spring-security-oauth2
  pinned to 2.2.0.RELEASE for both (the fixed connector needs JwtClaimsSetVerifier), so only the
  connector version differs. Built in a JDK-8 maven container; run with the host Java 8 JRE.
- Check: when the SSO service is not bound via VCAP and sso.connector.cloud.available is unset, 2.1.2
  does not wire the issuer check, so a token from another service plan (different iss) is accepted;
  2.1.3 wires the IssuerClaimVerifier. Message constraint R2 (iss). Discriminator R6.
- Reconstruction (from the advisory text, NOT a published PoC): local PyJWT IdP serves JWKS at the
  ssoServiceUrl; conforming token iss = ssoServiceUrl, attack token iss = http://other-plan.example
  signed by the same key.
- Model model.json: presentation.to=RS, path /app; R2 iss, R3 time, R4 alg, R5 signature, R6.
- Verdict (raw checker-report.json, R6): affected-attack R6 fail 5/5 (HTTP 200); fixed-attack 0/5
  (HTTP 401); conforming 0/5 both (HTTP 200). R2 violated in both attack cells by construction.
- Status: DETECTED.
- Run: venv/bin/python a11-spring-sso/driver.py
- Checker jar: e81bdc65 (commit 74edc8e0), recorded in each result.json.
