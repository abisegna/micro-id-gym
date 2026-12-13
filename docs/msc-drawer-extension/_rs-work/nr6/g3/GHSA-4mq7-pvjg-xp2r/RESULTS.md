# GHSA-4mq7-pvjg-xp2r (CVE-2026-33496): Ory Oathkeeper authentication bypass by cache key confusion

Verdict: **NOT-VERIFIABLE** (not run).

- Advisory (api.github.com/advisories/GHSA-4mq7-pvjg-xp2r): the `oauth2_introspection` authenticator cache
  "does not distinguish tokens that were validated with different introspection URLs". With caching enabled
  and two introspection servers each accepting different tokens, a token validated against server A is
  accepted on a rule that introspects at server B. The fix adds the introspection server URL to the cache key.
- Release pair would be: Go module `github.com/ory/oathkeeper` < `0.40.10-0.20260320084801-198a2bc82a99`
  (affected) and that pseudo-version (fixed, commit 198a2bc82a99, 2026-03-20). Artefacts DO exist as official
  images (`oryd/oathkeeper:v0.40.9` affected; `oryd/oathkeeper:v26.2.0`, tagged 2026-03-20, carries the fix).
  Artefact availability is not the blocker.

## Reason it cannot be verified with the shipped jar and models

1. The distinguishing feature of this vulnerability is the identity of the introspection SERVER, not any
   field of the presented token. On the vulnerable path the token can be entirely valid-looking; the fault
   is that Oathkeeper serves the request from its cache WITHOUT sending an introspection request to the
   second server. The advisory's condition is therefore not carried by any HTTP message of the flow: on the
   cache hit there is no introspection request/response to server B to observe. (Per the task note: an access
   proxy whose advisory condition is not visible in an HTTP message of the flow is reported NOT-VERIFIABLE.)
2. The shipped reference models have no requirement that this could violate 5/5-vs-0/5:
   - `reference-oauth-introspection.json` carries only N1 (the introspection request carries the caller's
     authorization) and N2 (no response to an unauthorized request). Neither concerns which server validated
     the token, nor the `active` state of a token; there is no `presented_token.active` requirement anywhere.
   - `reference-token-presentation.json` (R1-R10b) binds a presented token to a single global trusted issuer
     (R2), audience (R1), scope (R8), etc. It has no per-rule / per-introspection-server binding. R2 is a
     single global value, so a two-server reconstruction cannot express "token of server A is wrong for a
     rule of server B" without a per-path issuer expectation, which the model does not support, and the
     priming request on rule A would itself appear to violate the same global R2.
   The brief forbids editing the Logger or the models, so the requirement the plan proposed
   (`presented_token.active`, a per-introspection-server binding) is not present and cannot be added here.

Conclusion: the bug cannot be expressed as a requirement violated in every affected-release attack run and in
no fixed-release attack run using the shipped jar + shipped models. Not run; no containers started.

Jar that would have been used: SHA-256 `1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d`.
