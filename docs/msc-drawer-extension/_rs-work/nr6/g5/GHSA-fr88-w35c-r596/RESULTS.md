# GHSA-fr88-w35c-r596 (CVE-2026-30967) - Parse Server OAuth2 adapter identity spoofing - C7

Verdict: **NOT-VERIFIABLE** with the shipped artefacts (the advisory's requirement is not in the shipped model
and the shipped Logger does not record the field value it needs; running it would need a Logger + model
extension, which the brief forbids ("Do not edit or rebuild the Logger or the models. Use the shipped jar only.")).

Jar SHA-256: `1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d`.

## Advisory

- npm `parse-server` < 8.6.22 (and 9.0.0-alpha.1..<9.5.2-alpha.9); fixed 8.6.22 / 9.5.2-alpha.9 (Node). From
  api.github.com/advisories: the generic OAuth2 adapter, configured without `useridField`, "only verifies that a
  token is active via the provider's token introspection endpoint, but does not verify that the token belongs to
  the user identified by `authData.id`." The fix defaults `useridField` to `sub` and compares the token subject
  (RFC 7662) to the claimed user id.

## Why it cannot be run with the shipped jar/model

- Discrimination requires comparing the **value** of the token subject to the **value** of the user id claimed
  in the request body (`authData.id`). NOT-RUN-PLAN row 83 states the needed work verbatim: "Logger: sub of the
  introspection answer and the user id claimed in the JSON body; model: equal between them."
- Shipped Logger `PresentedToken.describe()` records `presented_token.sub` as **presence only** ("present"), not
  its value (PresentedToken.java: `for (name in {"sub","nonce","jti"}) put(..., "present", ...)`). It also does
  not record the claimed `authData.id` for comparison.
- Shipped model `reference-token-presentation.json` has no requirement relating the token subject to a claimed
  user id (R1-R10b cover aud, iss, time, alg, signature, algorithm set, scope, kind, azp, client_id).
- The attack token is a fully valid token of user A (valid aud, iss, signature, time, azp); it satisfies every
  shipped requirement. The only fault is subject != claimed id, which no shipped requirement and no shipped-Logger
  field expresses. Attack and conforming are therefore indistinguishable in the recorded events.

Not deployed: a parse-server deployment (the generic OAuth2 adapter with an introspection provider) would not
change the verdict, because the shipped model has no equality requirement and the shipped Logger records the
subject only as "present". Evidence is the shipped model file and PresentedToken.java at this HEAD (9ae472f5).
(The sibling harness `bc/B1-parse-server/` already runs parse-server 8.6.x under the shipped Logger and confirms
the Logger records `presented_token.sub = present`, not its value.)

Leftovers: none (no container or image created for this case).
