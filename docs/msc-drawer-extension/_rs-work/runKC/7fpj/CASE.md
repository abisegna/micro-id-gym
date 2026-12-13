# A2 / GHSA-7fpj-9hr8-28vh (CVE-2023-0657): logout token exchanged for an access token

Advisory: "Keycloak was found to not properly enforce token types when validating signatures locally. An
authenticated attacker could use this flaw to exchange a logout token for an access token." Affected
`org.keycloak:keycloak-services` < 22.0.10 and 23.0.0..<24.0.3; first patched 22.0.10 and 24.0.3 (advisory
`first_patched_version`). The 22.0.x line is NOT on `quay.io/keycloak/keycloak` (only 24.x is), so the only
deployable official pair is **24.0.2 (affected) / 24.0.3 (fixed)**.

Intended model: `reference-token-presentation.json` with `presentation.to = AS`, `params = subject_token`,
`acceptedKinds = ["access"]`; detector R9 (the presented token is of a kind the endpoint accepts) + R6 (not served
if violated). The Logger derives `presented_token.kind`; a logout token is kind `logout`, so R9 would fail and R6
would separate affected (served) from fixed (rejected).

## Verdict: NOT-VERIFIABLE (attack not reproduced on the affected release)

The advisory and its references (GHSA, Red Hat bugzilla 2166728) publish **no PoC**. I reconstructed the stated
condition and it is **rejected by the affected release 24.0.2 itself**, so the vulnerable precondition could not be
reproduced within the passive scope and the available (official, pullable) image pair. Because the affected release
does not serve, the detection criterion (5/5 on affected attack) cannot be met by this reconstruction; this is a
limit of the reconstruction, not a MSC Drawer miss. No 20-run cell was produced (there is no reproduced attack to
record).

### What was built and observed (affected 24.0.2, `KC_FEATURES=token-exchange`, realm msc-rs-runkc)
1. A confidential client `cap` with a backchannel-logout URL, a user `vic`. A direct-access-grant login created a
   user session and a client session for `cap` (HTTP 200, access token issued).
2. An admin logout of `vic` made Keycloak POST a genuine **logout token** to `cap`'s backchannel URL (captured on a
   local server). Its claims: `typ = "Logout"`, `aud = "cap"`, `sub = <user id>`,
   `events = {"http://schemas.openid.net/event/backchannel-logout": ...}` (raw token not stored; claims only).
3. Legacy token exchange (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, client `cap` authenticated)
   with that logout token as `subject_token`, over several variants:
   - `subject_token_type=access_token` -> 400, `reason="subject_token validation failure"`.
   - `subject_token_type=jwt` / `id_token` -> 400, `reason="subject_token supports access tokens only"`.
   - no type / with `audience=cap` / with `requested_token_type` -> 400, same reasons.
   All rejected (`TOKEN_EXCHANGE_ERROR`, `error=invalid_token`), i.e. 24.0.2's **internal** token-exchange path
   already enforces the token type.

### Why it does not reproduce here
The phrase "validating signatures **locally**" points to a path where Keycloak validates the subject token's
signature with a locally held key rather than by session lookup, most plausibly a **brokered external-IdP token
exchange** (`subject_issuer` set to an external IdP) or an impersonation exchange gated by fine-grained-admin
permissions. The internal holder-of-token path that is reachable without those extra components (the one exercised
here) is not vulnerable on 24.0.2. Reproducing the external/brokered path would require guessing an undocumented
configuration; presenting a different, working attack as the advisory's is disallowed, so it was not done. The
`admin-fine-grained-authz` feature (needed for the impersonation-permission variant) also blocks admin credential
management in this image, which further obstructs that variant.

## Files
`driver-probe` notes only; no `runs/` cells (no reproduced attack). The probe scripts, the logout-token claims and
the Keycloak event log lines are in the scratchpad, not the repo (they contain a session id / a throw-away secret).

## Leftovers
The `msc-runkc-kc-affected` container (24.0.2) and realm are removed at the end of the case. 24.0.3 (fixed) was not
deployed, since the affected release does not exhibit the vulnerable behaviour via the reconstructed vector. The
image `quay.io/keycloak/keycloak:24.0.2` is removed. Nothing left running.
