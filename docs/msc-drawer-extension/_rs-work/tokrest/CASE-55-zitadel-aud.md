# Case 55 - GHSA-g5h5-m4hm-xjrr (CVE-2026-55669) - ZITADEL JWT IdP, missing aud (A11)

- Product: github.com/zitadel/zitadel (Go). Patched-versions field: affected 4.0.0..<4.11.0 and
  3.0.0..<3.4.11 (Go-module range < 1.80.0-v2.20.0.20260615132747-d184e976fc79); first_patched
  3.4.12 / 4.15.2.
- Advisory: ZITADEL's external JWT IdP checks the token signature and iss but NOT the aud. Any
  validly signed token from the trusted issuer is accepted, so a token minted for a different relying
  party on the shared IdP authenticates to ZITADEL. 4.15.2/3.4.12 add an optional required-audience
  check.
- Class: A (token presentation). In scope: the party consuming the presented JWT (ZITADEL's JWT IdP)
  omits the aud check.
- Matching requirement: R1 (presented_token.aud identifies the consumer). R6 separates affected
  (completes the JWT-IdP intent) from fixed (rejects the foreign aud).
- Attack: reconstruction (**) - present a validly signed JWT whose aud names another relying party.
  No published PoC.
- Verdict counts: none (NOT-RUN).
- Status: NOT-RUN. Cause: requires a ZITADEL multi-container deployment (zitadel + postgres) with a
  JWT-IdP template configured against an external issuer and a driver for the external-IdP intent
  flow; the images+volumes exceed the ~2 GiB disk headroom above the 12 GiB hard stop. A separate
  agent already runs a zitadel deployment on this shared Docker (msc-a9rest-zit-*) that must not be
  touched or reused.
- Commit: see tokrest commit. Leftovers: none.
