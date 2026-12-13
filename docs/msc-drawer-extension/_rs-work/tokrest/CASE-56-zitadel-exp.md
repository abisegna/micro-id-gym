# Case 56 - GHSA-v77h-2w3m-94hx (CVE-2026-56665) - ZITADEL JWT IdP, missing exp (A11)

- Product: github.com/zitadel/zitadel (Go). Patched-versions field: affected 4.0.0-rc.1..<4.15.2 and
  <3.4.12; first_patched 3.4.12 / 4.15.2. Pairing: affected 4.15.1 / fixed 4.15.2.
- Advisory: in the external JWT IdP validation pipeline, if an incoming JWT omits the exp claim
  entirely, the expiration block is silently skipped - the token is treated as valid forever.
  4.15.2/3.4.12 explicitly reject a JWT lacking exp.
- Class: A (token presentation). In scope: the consumer omits the expiry check on the presented JWT.
- Matching requirement: R3 (presented_token.time must be valid). Note: shipped R3 has no explicit
  "missing" policy; whether the Logger reports time as invalid vs valid for a token with NO exp claim
  is a behavior that would need confirmation on a run (Logger must not be modified). If a missing exp
  is not surfaced as a time violation, this would be class B (Logger extension).
- Attack: reconstruction (**) - present a validly signed JWT with no exp claim. No published PoC.
- Verdict counts: none (NOT-RUN).
- Status: NOT-RUN. Cause: same ZITADEL deployment blocker as case 55 (disk headroom below the
  12 GiB stop on a shared machine; another agent's zitadel must not be touched). Plus the R3
  missing-exp open question above.
- Commit: see tokrest commit. Leftovers: none.
