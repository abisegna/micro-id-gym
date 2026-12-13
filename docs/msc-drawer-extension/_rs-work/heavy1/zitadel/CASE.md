# zitadel GHSA-xqxv-4jc2-x56x / CVE-2026-55672 - owned and COMPLETED by live sibling a9rest (not duplicated)

- Advisory patched-versions field: affected `< 1.80.0-v2.20.0...0973b074b488` (i.e. 4.x <= 4.15.1, 3.x <= 3.4.11);
  first patched 4.x `v4.15.2`, 3.x `v3.4.12`.
- This case requires PostgreSQL + a full zitadel instance + two OIDC clients + a user login, and was assigned to
  heavy1. A live sibling agent (a9rest, directory _rs-work/a9rest) was concurrently running it and has COMPLETED it
  with a full 20-run experiment on official images ghcr.io/zitadel/zitadel:v4.15.1 (affected) and :v4.15.2 (fixed),
  PostgreSQL 16, verdict DETECTED on I3b/I3 (authorization-code injection: client A obtains a code via a real login
  through the proxy; client B authenticates the token request and redeems A's code; affected issues a token 5/5,
  fixed rejects with 400 invalid_client 5/5). See _rs-work/a9rest/result-zitadel.json and runs/zit-*.
- heavy1 did NOT duplicate this case: running a second zitadel+postgres stack on the shared 16 GB host while
  a9rest's zitadel containers (msc-a9rest-zit-aff, msc-a9rest-zit-pg) are up risks memory contention and container
  conflict, and would only reproduce an already-complete sibling result. This follows the sibling-ownership
  convention used in lnot (social-auth-core, sigstore, Nginx-UI).
- Status: DETECTED (per live sibling a9rest's raw runs; not re-run by heavy1). Verdict file is a9rest's, not heavy1's.
