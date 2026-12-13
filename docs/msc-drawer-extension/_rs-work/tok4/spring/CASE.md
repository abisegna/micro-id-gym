# Spring Security CVE-2018-15801 / GHSA-27xw-p8v6-9jjr (resource server, iss check)

- Advisory versions: `org.springframework.security:spring-security-core` and `:spring-security-oauth2-jose`
  `>= 5.1.0, < 5.1.2`; fixed `5.1.2`. Releases run: affected `5.1.1.RELEASE`, fixed `5.1.2.RELEASE`
  (prebuilt fat jars of the minimal RS in `app/`; built earlier with maven:3.8-eclipse-temurin-8).
- Reconstruction (from the advisory description; NOT a published PoC). JwtIssuerValidator compared the
  configured issuer with the token iss via `java.net.URL.equals` (compares hosts by resolved IP). Conforming
  token iss `http://127.0.0.1:11601`; attack token iss `http://localhost:11601`, same signing key. The fix
  compares the issuer as a String.
- Model `model.json`: presentation.to=RS, path /app; R2 iss, R3 time, R4 alg, R5 signature, R6. (aud is not
  checked by this RS, so R1 is dropped.) Discriminator R6.
- Verdict (raw checker-report.json, R6): affected-attack 5/5 fail (HTTP 200), fixed-attack 0/5 (HTTP 401),
  conforming 0/5 on both (HTTP 200). R2 (iss) is violated in both attack cells by construction.
- Status: **DETECTED**.
- Run: `venv/bin/python spring/driver.py` (IdP 11601, RS 11602, Logger 11610).
