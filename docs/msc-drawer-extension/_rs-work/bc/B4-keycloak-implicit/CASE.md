# B4, Keycloak implicit-flow bypass via forged client data at session restart (GHSA-hq3p-w4xv-x7vp, CVE-2026-7571)

Verdict: **NOT RUN**. No attack was reproduced; no runs were recorded. No model change was made. Reason below.

The fix (commit 56bbfa3d, SessionCodeChecks.java) stops Keycloak from taking response_type, response_mode and state
from the client-supplied `client_data` parameter when an authentication session is restarted (multi-tab / KC_RESTART);
before it, an attacker could force `response_type=token` (implicit) for a client that has the implicit flow disabled.

Why not run:
- The advisory gives no request. Reproducing the effect needs a real browser login that reaches a session restart
  carrying a forged `client_data`, with the authentication cookies and the KC_RESTART state Keycloak sets; this cannot
  be driven faithfully and deterministically in this harness (no browser), and reconstructing a request from the fix
  commit would be a constructed attack, not the advisory's.
- The plan's candidate requirement (the response_type answered is one allowed for the client, in
  reference-oidc-idp-authz.json) has no MUST on the authorization server (RFC 6749, Section 4.2.2.1 is an error-code
  definition), so it would be weakly grounded even if the flow were reproduced.
Per the honesty rule the case is left as a miss with this cause rather than scored on a constructed attack.
