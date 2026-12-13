# c3m2 — authentik SAML Source XSW (CVE-2026-47201 / GHSA-c3m2-jqmq-pvp3)

Tag c3m2. Ports 13000-13049 only. Class A: shipped model, Logger, Checker and jar unchanged.
Reference jar pinned from HEAD (`git show HEAD:frontend/msc-logger-2/msc-logger-2.jar`),
`jar_sha256 = 6ae59d5a414ac8348c3591cae71684d1e5e83a1579dfeccac329b3b60c4c9713`
(verified identical before the affected batch and before the fixed batch).

## Product and advisory
- Product: authentik (goauthentik.io) acting as a **SAML Source** (upstream SAML federation, authentik is the SP/ACS).
- Advisory: XML Signature Wrapping in the SAML Source ACS. An upstream-IdP account holder reuses a valid signed
  assertion to authenticate as another federated user.
- Patched versions (from the advisory `patched-versions`): 2026.5.1, 2026.2.4, 2025.12.6. The ghcr `server:2026.5.1`
  image is missing, so the runnable pair is **2026.2.3 (affected) / 2026.2.4 (fixed)**, both `ghcr.io/goauthentik/server`
  (native arm64). PostgreSQL `postgres:16-alpine`, Redis `redis:7.4.7-alpine`, both official images.

## Deployment
- Upstream IdP: own Keycloak realm `msc-rs-c3m2` on the shared Keycloak (:8080), one SAML client
  `msc-c3m2-authentik-sp` (Response and Assertion signed, RSA-SHA256, HTTP-POST, NameID = username), users
  `attacker` (genuine) and `victim` (XSW target).
- authentik SAML Source `kc`: SSO = the realm SAML endpoint, verification cert = the realm signing cert,
  `signed_assertion=true`, `signed_response=false`, `user_matching_mode=username_link`, default source flows.
  Local users `attacker` and `victim` pre-created so matched federated logins complete without an interactive prompt.
- Topology through one MSC Logger `StandaloneProxy` (:13030, User-Agent): KC (:8080, IdP) ->
  authentik ACS `/source/saml/kc/acs/` (:13010, SP) -> an app-access shim `/app` (:13020, SP) that returns the
  authentik session's own `username` flat (so the served account is observable as T4.@response.username).
- Model: shipped `reference-saml-sso.json`, fitted to the deployment only (S1 = ACS URL, S20 map = KC SSO -> issuer,
  trustedSigners = realm signing-cert fingerprint). No requirement added or weakened. See
  `runs/reference-saml-sso-fitted.json`.

## Attack — XSW reconstruction (**)
No public PoC; the attack is our reconstruction, marked (**). Derived from the affected source
(`authentik/sources/saml/processors/response.py`), whose `_verify_assertion_signature` verifies the single
`/Response/Assertion/Signature` and then consumes `signature.getparent()`.
Shape (see `xsw-reconstruction.py`, variant `nest`): a legitimate login as `attacker` yields a Keycloak response
with a signed assertion; we remove the (unrequired) Response signature, make the sole `/Response/Assertion` a
**forged** assertion (new ID, NameID = `victim`) that carries the genuine, still-valid `<Signature>` as its child,
and stash the genuine assertion content (its own signature stripped, original ID kept) inside a `<saml:Advice>`
sibling. xmlsec resolves the Reference `#<genuine-id>` to the stashed content, and because of exclusive C14N the
digest is unchanged, so the signature verifies; the signature's parent is the forged assertion, so the affected
release consumes `victim`. The 2026.2.4 fix binds the signature's Reference URI to the parent assertion's own ID
(`_verify_signature(node, target)`), so the forged-parent/genuine-reference mismatch is rejected.

## Results (5 attack + 5 conforming per release; raw `runs/<rel>-<mode>-<n>/checker-report.json`)

| release | mode | S22 | S23 | S26 | served account |
|---|---|---|---|---|---|
| 2026.2.3 (affected) | conforming | 0/5 | 0/5 | 0/5 | attacker (5/5) |
| 2026.2.3 (affected) | attack | 5/5 | 5/5 | **5/5** | victim (5/5) |
| 2026.2.4 (fixed) | conforming | 0/5 | 0/5 | 0/5 | attacker (5/5) |
| 2026.2.4 (fixed) | attack | 5/5 | 5/5 | **0/5** | none / 400 (5/5) |

Separating requirement per the paper criterion: **S26** (the account served after login is the principal the signed
assertion names) — violated 5/5 on the affected attack, 0/5 on the fixed attack, 0/10 on the conforming runs.
On the affected attack `T4.@response.username = victim` while the valid signature covers `attacker`; the fixed
release rejects the wrapped response (ACS 400), serves no account, so S26 is not evaluable.

### Violations on other requirements (reported separately, per CRITERION-DECISION.md)
- **S22** fails 5/5 on *both* attack cells: the wrapped message carries two `<Assertion>` elements (`"holds 2
  Assertion elements, expected one"`). This is the wrapping detection on the message itself and does not depend on
  whether the SP accepts it, so S22 does not separate the releases.
- **S23** fails 5/5 on *both* attack cells: the driver always issues the app-access request to the shim `/app`, so
  T4 is present by label even when the fixed release denied the login; S23 (`no access after an untrusted signature`)
  therefore fires in both and does not separate. It is a harness/model-scope observation, not a case failure.
- `field:T1.RelayState` / `field:T2.RelayState` deviations appear in all 20 runs (authentik's SAML Source does not
  use RelayState); field-level, not a constraint failure, unrelated to the advisory.

## Verdict
**DETECTED.** Criterion met on S26 (5/5 affected-attack, 0/5 fixed-attack, 0/10 conforming), read from the raw
checker-report.json files.

## Leftovers / cleanup
See the final report. All c3m2 containers removed, realm `msc-rs-c3m2` deleted, pulled authentik images removed;
Keycloak/other agents untouched. Secrets, cookies, certificates and the raw SAML XML are in the scratchpad only,
never in this folder.
