# GHSA-v436-q368-hvgg (CVE-2023-0091) - Keycloak client-registration, no revocation check - C3

Verdict: **NOT-VERIFIABLE** with the shipped artefacts (the advisory's requirement is not in the shipped model
and the shipped Logger derives no field that expresses it; running it would need a Logger + model extension,
which the brief forbids ("Do not edit or rebuild the Logger or the models. Use the shipped jar only.")).

Jar SHA-256: `1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d`.

## Advisory

- `org.keycloak:keycloak-core` <= 20.0.2, fixed 20.0.3 (Java). From api.github.com/advisories: a leaked access
  token can be revoked, "However, the check is not performed in client-registration endpoints." i.e. the
  client-registration endpoint accepts an access token that has already been revoked (RFC 7009).

## Why it cannot be run with the shipped jar/model

- Discrimination requires knowing the presented token is **revoked** (introspection `active=false`, RFC 7662),
  and an ordering (presentation *after* the revocation request). NOT-RUN-PLAN row 76 states the needed work
  verbatim: "Logger: read the introspection answer (active, iss, scope, sub) ... derive presented_token.active;
  model: new R-id presented_token.active in reference-token-presentation.json, added to R6."
- Shipped model `frontend/msc-logger-2/config/reference-token-presentation.json` has constraints R1-R5, R7-R10b,
  R6 only. There is **no** `active`/revocation requirement.
- Shipped Logger `PresentedToken.describe()` derives, for a presented JWT, only: format, alg, typ, kid, iss, aud,
  azp, client_id, exp, iat, nbf, scope, token_use, claim_typ, kind, sub (presence), nonce (presence), jti
  (presence), time, signature. It does not read any introspection/revocation response and derives no `active`
  field. A revoked-but-unexpired token is therefore indistinguishable from a live one in the recorded events.
- Both the attack token (revoked) and a conforming token (live) satisfy every shipped requirement (valid iss,
  aud, signature, time), so no shipped requirement separates them.

Not deployed: deploying Keycloak 20.0.2/20.0.3 would not change the verdict, because the shipped model has no
requirement the attack would violate and the shipped Logger cannot derive one. Evidence is the shipped model
file and PresentedToken.java in this same HEAD (9ae472f5).

Leftovers: none (no container, image or realm created; the shared Keycloak on 127.0.0.1:8080 was not touched).
