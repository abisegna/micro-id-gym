# A11 / spring-security-oauth2-jose GHSA-cvc6-q2cp-2xhw (CVE-2026-22748)

- Product: org.springframework.security:spring-security-oauth2-jose (resource server).
- Versions run: affected 6.5.9, fixed 6.5.10 (Maven Central, via spring-boot 3.5.6, java 17).
  Advisory affected ranges 6.3.0-6.3.14 and 6.4.0-6.4.14 have no fix; the 6.5 line is fixed at 6.5.10.
- Check: when the JwtDecoder is built with NimbusJwtDecoder.withIssuerLocation(...).build() and no
  separate issuer OAuth2TokenValidator is configured, affected releases leave issuer validation off;
  the fix restores it. Message constraint R2 (iss, RFC 9068 S4 / OIDC Core 3.1.3.7 step 2).
- Reconstruction (from the advisory text, NOT a published PoC): local PyJWT IdP serves OIDC discovery +
  JWKS at the configured issuer; conforming token iss = that issuer, attack token iss = a different value
  signed by the same key. Marked as a reconstruction.
- Model model.json: presentation.to=RS, path /app; R2 iss, R3 time, R4 alg, R5 signature, R6. R1 (aud)
  dropped (this decoder does not check aud). Discriminator R6.
- Verdict (raw checker-report.json, R6): affected-attack R6 fail 5/5 (HTTP 200); fixed-attack R6 fail
  0/5 (HTTP 401); conforming 0/5 on both (HTTP 200). R2 violated in both attack cells by construction.
- Status: DETECTED.
- Run: venv/bin/python a11-spring-sec/driver.py
