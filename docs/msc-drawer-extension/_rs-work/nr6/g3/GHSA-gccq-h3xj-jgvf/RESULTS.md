# GHSA-gccq-h3xj-jgvf (CVE-2024-25108): Pixelfed does not check OAuth scopes on API routes

Verdict: **NOT-VERIFIABLE** (not run).

- Advisory (api.github.com/advisories/GHSA-gccq-h3xj-jgvf): Pixelfed `>=0.10.4, <0.11.11` checks only that a
  request is authenticated by an access token and that the user owns the resource / is an admin; it does NOT
  check that the OAuth client was granted the scope the route requires. A `read`-scoped access token can
  perform `write` / `admin:*` actions. Fixed in 0.11.11. The intended model mapping is R8 (the scope of the
  presented access token must cover the requested path) with R6 (not served if R8 is violated).

## Reason it cannot be verified with the shipped jar and model

1. The shipped Logger cannot read the scope of a Pixelfed access token.
   - `frontend/msc-logger-2/src/eu/fbk/msclogger/PresentedToken.java` (line 168) derives the token's claims
     only from the JWT claims `iss, aud, azp, client_id, exp, iat, nbf, scope, token_use` - i.e. it reads a
     single `scope` string claim (RFC 9068 form). It does NOT read a `scopes` array, and there is no linkage
     of a presented token to a prior token-endpoint response to recover its scope.
   - In the Checker, R8 (`reference-token-presentation.json`) reads only `presented_token.scope` against
     `requiredScopes`; a token without the `scope` claim is explicitly "not evaluable" (never violated).
   - Pixelfed issues its access tokens with `laravel/passport ^11.0` (confirmed in its composer.json for
     v0.11.10). Laravel Passport / league/oauth2-server JWT access tokens carry the granted scopes in a
     `scopes` array claim and have no `scope` string claim. The Logger therefore records no
     `presented_token.scope`, so R8 is "not evaluable" and R6 cannot fire. The advisory's condition cannot be
     expressed as a requirement violated 5/5-vs-0/5. The brief forbids editing the Logger or the model.
2. Secondary blocker: there is no official Pixelfed image in an allowed registry. Docker Hub `pixelfed/pixelfed`
   has 0 tags (the project ships a docker-compose that builds from source, not a published release image).

Not run; no containers started.

Jar that would have been used: SHA-256 `1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d`.
