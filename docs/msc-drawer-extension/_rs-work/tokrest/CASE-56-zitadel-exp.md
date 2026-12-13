# Case 56 - GHSA-v77h-2w3m-94hx (CVE-2026-56665) - ZITADEL JWT IdP missing exp (A11) - NOT-RUN

- Product: github.com/zitadel/zitadel. Patched field: affected 4.0.0-rc.1..<4.15.2 and <3.4.12;
  first_patched 4.15.2 / 3.4.12. Pairing 4.15.1 / 4.15.2.
- Advisory: in the external JWT IdP validation pipeline, a JWT that omits exp is silently accepted
  (treated as valid forever). In scope; requirement R3 (presented_token.time), discriminator R6.
- This pass: same ZITADEL v4.15.1 deployment and JWT-IdP configuration as case 55 (would cover both
  cases from one deployment).
- Blocker: identical to case 55 - the external JWT cannot be presented to ZITADEL's JWT-IdP callback by a
  scripted user agent; ZITADEL rejects the header-injected callback before verification (no JWKS fetch),
  requiring its internal interactive login session. No run produced.
- Open model question (for a future run that reaches the validation path): shipped R3 has no explicit
  `missing` policy, so whether the Logger reports a token with NO exp as a time violation must be
  confirmed on evidence; if a missing exp is not surfaced, this would be class B (Logger extension).
- Status: NOT-RUN (cause as case 55: presentation to the JWT-IdP validation path over HTTP not reproducible
  headlessly). Requirement mapping (R3) confirmed in scope.
- Leftovers: none (shared with case 55; nothing left running; no run folders).
