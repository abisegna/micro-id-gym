# nocodb GHSA-8m7c-hf24-5g47 / CVE-2026-47386 - NOT-DETECTED (race not observed 5/5 through the passive logger)

- Advisory patched-versions field: affected `<= 2026.05.0`, first patched `2026.05.1`.
- Releases run: official images `nocodb/nocodb:2026.05.0` (affected) and `2026.05.1` (fixed), one container
  per release (sqlite, single image), removed after each.
- Root cause (source, packages/nocodb/src/modules/oauth/services/oauth-token.service.ts@2026.05.0,
  exchangeCodeForTokens): `getByCode` -> `if (authCode.is_used)` read -> `OAuthToken.insert` -> `markAsUsed(code)`
  as an unconditional UPDATE at the END (non-atomic). Two concurrent exchanges both pass the is_used check and both
  mint a token. 2026.05.1 replaces this with an atomic compare-and-swap (`claimByCode`, WHERE code=? AND
  is_used=false) before insert, so only the first caller wins.
- Flow driven over HTTP (no interactive page): signup super-admin (POST /api/v1/auth/user/signup), create a public
  PKCE OAuth client (POST /api/v2/internal/nc/nc?operation=oAuthClientCreate), obtain a code
  (POST /api/v2/oauth/authorize, approved=true, S256 PKCE). These setup steps are out of band; only the token
  exchange(s) (POST /api/v2/oauth/token) are recorded through the MSC proxy (Client listener).
- Requirement under test: I14 (authorization code single-use) in shipped reference-oidc-idp-code.json. Attack = two
  concurrent exchanges presenting the SAME code+verifier (the advisory race). Conforming = one exchange.
- PoC fidelity: direct (no proxy) the race double-issues a token 8/8 on 2026.05.0 and 0/8 on 2026.05.1
  (racecheck.py), confirming the vulnerability is real and the fix effective.

Raw verdict (runs/*/checker-report.json via summarize.py -> result.json):
| cell | I14 violated | note |
|---|---|---|
| aff attack | 3/5 | race won (two 200s) in 3 of 5 runs; lost (one 200 + invalid_grant) in 2 |
| aff conforming | 0/5 | clean |
| fix attack | 0/5 | always one 200 + one invalid_grant |
| fix conforming | 0/5 | clean |

A second affected-attack cell with barrier-synced raw-socket sends (runs-barrier/) also reached only 3/5.

Status: NOT-DETECTED. Cause: the MSC Logger proxy serializes the two concurrent token exchanges in ~2 of 5 runs,
so the second exchange observes the code already redeemed and fails; I14 is violated only 3/5 (not 5/5) on the
affected attack, so the paper's 5/5 criterion is not met. The vulnerability and its fix are real (8/8 vs 0/8
directly); it is the passive-observation of the concurrency that is not reliable 5/5.
Structural codes missing:T1/T2 appear in every cell because nocodb's /api/v2/oauth/authorize returns the code in a
JSON body (not a 302 Location), so the shipped AuthRequest/AuthResponse are not matched; this does not affect I14.
