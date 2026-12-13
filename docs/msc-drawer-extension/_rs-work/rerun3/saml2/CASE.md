# saml2 CVE-2018-7644 / GHSA-923w-2xv2-7pr8 (rerun3)

Package simplesamlphp/saml2. Affected 3.1.2, fixed 3.1.3 (xmlseclibs 3.1.5 in both). Pair named by the advisory.

## Vector (PoC, not a reconstruction)
HTTP-Redirect binding, the path the vendor advisory SSPSA 201802-01 names: `SAML2\HTTPRedirect::validateSignature`.
Key-confusion: a forged SAMLResponse (attacker's NameID, no XML signature) is delivered to the SP over HTTP-Redirect
with a detached query signature `SigAlg=http://www.w3.org/2000/09/xmldsig#hmac-sha1`, whose HMAC secret is the IdP's
PUBLIC key PEM (exactly what `Utils::castKey()` derives). On 3.1.2 `castKey` casts the RSA public key to an HMAC key
and `verifySignature` returns boolean true -> the SP authenticates the attacker. On 3.1.3 `castKey` whitelists only
RSA_* and throws "Unsupported signing algorithm.".
Smoke (direct, no proxy): 3.1.2 attack -> `{"authenticated":"True","username":"attacker-admin"}`; 3.1.3 attack ->
`{"authenticated":"False","reason":"exception:Unsupported signing algorithm."}`; conforming (detached RSA-SHA256) ->
`True/rs-tester` on both.

## SP / IdP
SP `sp.php`: receives the Response via `Binding::getBinding(HTTP-Redirect)->receive()` then authenticates with
`$response->validate($rsaPublicKey)` (the vulnerable check only). Self-contained throwaway IdP RSA key/cert generated
at run time (scratchpad, not committed). No Keycloak. Queries built by `build.php` with the installed library.

## Model / tool
Shipped Checker jar `frontend/msc-logger-2/msc-logger-2.jar` (SHA-256 e81bdc65...; the brief's b8bfd6fa is stale -
the tracked jar was re-committed on 2026-12-13, commit 74edc8e0). Model `models/model.json`: shipped
`reference-saml-sso.json` fitted to this deployment (S1 ACS, S20 map, trustedSigners = throwaway cert DER SHA-256,
T3 SAMLResponse in query). Logger config references the signer cert as `signer.crt` (a run-time public cert, moved
out of the repo before commit).

## Verdict: DETECTED (via S23; S26 agrees)
Designated requirement S23 ("no access to the application after a Response without a trusted signature"); raw counts
from each run's `checker-report.json`:

| cell | S22 | S23 | S26 |
|---|---|---|---|
| 3.1.2 (affected) attack 1-5 | 5/5 | **5/5** | 5/5 |
| 3.1.2 conforming 1-5 | 0/5 | 0/5 | 0/5 |
| 3.1.3 (fixed) attack 1-5 | 5/5 | **0/5** | 0/5 |
| 3.1.3 conforming 1-5 | 0/5 | 0/5 | 0/5 |

S23 violated 5/5 on the affected attack and 0/5 on the fixed attack; conforming runs violate nothing on S22/S23/S26.
S22 fails on both attack cells because the forged message carries no signature the Logger can verify (hmac-sha1 is not
a detached-signature algorithm it accepts) - the same message on both releases, so S22 alone does not separate; the
separation is that the affected SP grants access to it (T4 present -> S23) and the fixed SP denies it (no T4). S26
("account served = signed principal") agrees: 5/5 vs 0/5.

Reported separately (CRITERION-DECISION): every cell also carries `missing:T1`,`missing:T2` because this SP-focused
harness records only the presentation legs (T3 ACS, T4 app access); there is no live IdP leg. These are constant
across all 20 cells and do not affect the S23/S26 separation. The fixed attack additionally has `missing:T4` (the SP
rejected, so the browser never reached the application), which is exactly why S23 is satisfied there.

Raw data: `runs/<release>-<scenario>-<n>/{events.jsonl,checker-report.json,config.json,proxy.log}`.
