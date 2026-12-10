# Predictions for the IdP-side CVEs (Amendment 6)

Committed before the first measured run of each case. "Requirement" is the requirement of profile v3 predicted to be
violated in every attack run on the affected release and in none on the fixed release. A conforming login (no attack)
is run on both releases and is predicted to violate nothing.

| # | Product | CVE | Party | Attack on the wire | Requirement |
|---|---|---|---|---|---|
| I1 | Pocket ID | CVE-2026-28512 | IdP (OIDC) | authorization request with redirect_uri `https://registered@attacker/cb` | M10 |
| I2 | Pocket ID | CVE-2026-28513 | IdP (OIDC) | token request of client B with the code issued to client A | M11 |
| I3 | Pocket ID | CVE-2026-55834 | IdP (OIDC) | `prompt=none` with unregistered redirect_uri, logged-out browser | M10 |
| I4 | Tinyauth | CVE-2026-32245 | IdP (OIDC) | token request of client B with the code issued to client A | M11 |
| I5 | @node-oauth/oauth2-server | CVE-2026-41213 | AS (OAuth) | short code_verifier; second token request with the same code after a failed one | M12 |
| I6 | Admidio | CVE-2026-41669 | IdP (SAML) | unsigned AuthnRequest for an SP that requires signed requests | M13 |
| I7 | Admidio | CVE-2026-41670 | IdP (SAML) | AuthnRequest with the SP's EntityID and an attacker ACS URL | M10 |
| I8 | Authlib (AS) | CVE-2026-44681 | AS (OIDC) | implicit request without openid and an unregistered redirect_uri | M10 |
| I9 | Authlib (AS) | CVE-2026-41479 | AS (OAuth) | unsupported response_type and an unregistered redirect_uri | M10 |
| I10 | Spring Authorization Server | CVE-2026-41008 | AS (OAuth) | invalid request_uri with an unregistered redirect_uri | M10 |
| I11 | @better-auth/oauth-provider | GHSA-p2fr-6hmx-4528 | AS (OAuth) | token request with a resource not requested at authorization | M15 |
| I12 | Authorizer | CVE-2026-54072 | IdP (OIDC) | authorization request with an unregistered redirect_uri, logged-in browser | M10 |
| I13 | Backstage auth backend | CVE-2026-73563 | AS (OAuth) | redirect_uri matching the allowlist glob across URL components | M10 |
| I14 | Medplum | CVE-2026-53728 | AS (OAuth) | redirect_uri that prefix-matches the registered one | M10 |
| I15 | Authlib (AS) | CVE-2026-114619 | AS (OIDC) | implicit `id_token` request with openid from a client registered without it | M14 |
