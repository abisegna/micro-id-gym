# backstage GHSA-wqvh-63mv-9w92 / CVE-2026-32235 - NOT-VERIFIABLE (interactive consent / no runnable artifact)

- Advisory patched-versions field: `@backstage/plugin-auth-backend` affected `< 0.27.1`, first patched `0.27.1`.
- Mechanism (verified from fix commit 6042dd0c, plugins/auth-backend/src/service/OidcService.ts): the experimental
  OIDC provider matches a client's redirect_uri against `allowedRedirectUriPatterns` by RAW STRING
  (matcher.isMatch(redirectUri, pattern)). A crafted URI with URL userinfo syntax,
  `http://localhost:3000@attacker.example/callback`, matches the pattern `http://localhost:*` yet `new URL()`
  resolves the host to `attacker.example`. The fix adds validateRedirectUri() that normalizes to origin+pathname
  before matching. The provider's test added by the fix asserts the crafted URI now throws 'Invalid redirect_uri'.
- Why NOT-VERIFIABLE here:
  1. No standalone runnable release artifact: the affected/fixed code ships only as an npm plugin mounted inside a
     full Backstage backend (new backend system, createBackend + core services). There is no official Docker image
     or release artifact of the experimental OIDC provider alone.
  2. The experimental Dynamic Client Registration / Client ID Metadata Documents features must be explicitly
     enabled (non-default) and `allowedRedirectUriPatterns` configured.
  3. The advisory's observable effect (the authorization code delivered to the attacker host, which the shipped
     requirement I1 would catch on the authorize response Location) is emitted ONLY after an interactive OAuth
     CONSENT approval ("If a victim approves the resulting OAuth consent request..."). That consent step cannot be
     driven through the passive MSC proxy headlessly in this environment.
- Status: NOT-VERIFIABLE. Cause: interactive consent not drivable headlessly through the passive logger, and no
  standalone runnable release artifact for the experimental provider (full Backstage app scaffold out of scope).
  This matches lnot's NOT-RUN reason (Node backend, experimental OIDC provider + DCR, interactive consent).
