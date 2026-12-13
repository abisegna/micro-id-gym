# GHSA-rcm4-jv5g-wccm — zfr/zfr-oauth2-server-module

Verdict: **NOT-VERIFIABLE** (the discriminating requirement is not in the shipped model, and the
signal is not on the wire as a token claim). Not run.

- Package: `zfr/zfr-oauth2-server-module` (Composer / PHP, Zend Framework 2 module). Affected
  `< 0.1.2`, fixed `0.1.2` (fix commit `2ca5bb1c`)
  (advisory api.github.com/advisories/GHSA-rcm4-jv5g-wccm).
- Advisory: "tokens weren't checked for validity/expiration" — server-side **opaque** access tokens
  were accepted after expiry. Requirement in scope (per NOT-RUN-PLAN class C3): a new
  `presented_token.active` derived from the introspection answer / `expires_in` / revocation, added
  to R6 (RFC 7662 §2.2 `active`; RFC 7009 §2.1).

## Why it cannot be scored with the shipped tool

The shipped model `frontend/msc-logger-2/config/reference-token-presentation.json` (jar HEAD
9ae472f5) contains requirements R1, R2, R3, R4, R5, R6, R7, R8, R9, R10, R10b. There is **no**
`presented_token.active` requirement and **no** handling of an introspection/revocation answer
(grep for `active|introspect|revocation|expires_in` = 0 hits). R3 (validity) requires the token to
carry `exp`/`nbf` claims; the zfr token is an **opaque** server-side token that carries no claim on
the wire, so R3 cannot apply and no shipped requirement would be violated by an expired-opaque-token
presentation.

Scoring this advisory under the detection criterion (a requirement violated 5/5 on the affected
release and 0/5 on the fixed release) is impossible with the shipped jar: the requirement that would
distinguish the two releases does not exist in the shipped model, and the brief forbids editing or
rebuilding the Logger or the models. This is NOT-VERIFIABLE with the shipped tool, not a miss of a
present requirement. (The 2014-era ZF2 app is also a heavy deployment, but the determining reason is
the model gap above.)

Jar SHA-256 (git show HEAD:frontend/msc-logger-2/msc-logger-2.jar, HEAD 9ae472f5):
`1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d` (not exercised for this case).
