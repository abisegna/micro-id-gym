# GHSA-5h2m-4q8j-pqpj (CVE-2025-69196) — fastmcp OAuthProxy token audience at issuance

Group nr6/g4. Jar (shipped HEAD) SHA-256: `1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d`. No model/Logger/jar modified; no run performed.

## Case
fastmcp < 2.14.2 / fixed 2.14.2 (PyPI). Advisory (api.github.com): the OAuth Proxy ignores the `resource`
parameter of the authorization/token request and issues the access token with
`audience = base_url/mcp` (the `JWTIssuer` is built from `base_url`, not from the requested resource).
Because the issued token is not audience-restricted to the requested resource, a token obtained via a
malicious MCP server advertising the benign proxy as its AS can be replayed against the benign MCP server.
Violated clause: RFC 8707 §2.2 — "The authorization server **SHOULD** audience-restrict issued access tokens
to the resource(s) indicated by the `resource` parameter" (a SHOULD).

## Why NOT-VERIFIABLE (no reference requirement for the violated check)
- The defect is on the **issuance** side: the `aud` of the token in the **token response** should equal the
  request's `resource` parameter. The shipped `reference-token-presentation.json` requirement R1 checks the
  `aud` of a **presented** token against the configured consuming party at a **resource server**
  (presentation side); no shipped requirement compares the `aud` of the **issued** token (token response)
  against the `resource` parameter of the issuance request.
- Reproducing it (NOT-RUN-PLAN class C8) requires (a) a **Logger change** — decode the JWT access token in the
  token response and extract `aud`, which the shipped Logger does for the ID Token but not for the token
  response here — and (b) a **new model requirement** comparing issued `aud` to the requested `resource`.
  Both are disallowed by the brief (use the shipped jar only; do not edit the Logger or the models; if there
  is no reference requirement for the violated check, write NOT-VERIFIABLE and do not add a requirement).
- The clause is additionally only a SHOULD.

**NOT-VERIFIABLE** — the violated check (issued-token audience = requested resource, at the token endpoint)
has no shipped reference requirement and cannot be recorded without a Logger change.
