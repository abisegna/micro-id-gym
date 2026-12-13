# A2 / GHSA-j97h-3f8r-mrjr (CVE-2026-11800): JWT algorithm confusion in Keycloak's JWT Authorization Grant

Advisory: "authentication bypass via jwt algorithm confusion" in the JWT Authorization Grant flow; an attacker with
valid client credentials forges an assertion to bypass signature verification. Affected `org.keycloak:keycloak-services`
< 26.6.4; first patched 26.6.4 (advisory `first_patched_version`). Fix commits 6d61885 / d343c73 remove symmetric
algorithms from the JWT public-key validators (the HMAC branch of HardcodedPublicKeyLoader, which loaded the
configured public-key material as an HMAC secret).

Verdict: **DETECTED** by R6 of the shipped model `reference-token-presentation.json` (the party does not serve a
token response to a presentation that violates R7, i.e. whose algorithm is not one the deployment allows). R6 is
violated in 5/5 attack runs on the affected release and in 0/5 on the fixed release; the 10 conforming runs violate
nothing. Verdicts read from each run's raw `checker-report.json`. **Reconstruction** (the advisory and issue #50357
publish no PoC): the mechanism is rebuilt from the fix commits and the server docs.

## Releases
| | image | port | container |
|---|---|---|---|
| affected | `quay.io/keycloak/keycloak:26.6.3` | 11802 | msc-runkc-kc-affected |
| fixed | `quay.io/keycloak/keycloak:26.6.4` | 11803 | msc-runkc-kc-fixed |

Both started with `KC_FEATURES=token-exchange,admin-fine-grained-authz`. Realm `msc-rs-runkc` (created by the driver,
deleted with the containers): a federated IdP `fed` of type `jwt-authorization-grant` configured with a hardcoded
public key (`useJwksUrl=false`, `publicKeySignatureVerifier` = PEM of a throw-away RSA key); a confidential client
`svc` with the grant enabled (client attributes `oauth2.jwt.authorization.grant.enabled=true`,
`oauth2.jwt.authorization.grant.idp=fed`); a user `vic` linked to the federated subject `fed-user-1`. Logger proxy:
User-Agent on 11812. The RSA keypair is generated per task in the scratchpad; only its public key (PEM / JWKS) is used
in the repo. The client secret and admin passwords are generated per task and kept only in the environment/scratchpad.

## Attack (reconstruction of the advisory's algorithm confusion)
Token request `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`, `assertion=<forged JWT>`, confidential client
auth. The forged assertion is signed **HS256** with the HMAC secret equal to the DER (`SubjectPublicKeyInfo`) bytes of
the federated IdP's RSA public key (the public key is public). Conforming run: the assertion signed **RS256** with the
IdP private key. Before each run the driver clears the realm key cache (`POST /admin/realms/<realm>/clear-keys-cache`)
so the vulnerable hardcoded-key loader runs fresh and registers its HMAC key — the state after an IdP key
rotation / cache-TTL expiry / restart; this does not bypass anything on the fixed release. The assertion reaches the
AS over HTTP in the normal flow, so the case is in passive scope.

Observed: affected 26.6.3 issues an access token for the HS256 assertion (200) in 5/5 attack runs; fixed 26.6.4
rejects it with `invalid_grant` "Invalid signature algorithm" in 5/5. Both releases issue a token for the RS256
assertion. (With a JWKS-URL key config the confusion does not occur on either release; the bug is specific to the
hardcoded public-key path.)

## Deployment values (filled into the shipped model, `model.json`)
`presentation.to = AS`, `presentation.allowedAlgorithms = ["RS256"]`; `R1.values` = the two realm issuers (one per
port; the assertion aud is the issuing AS); `R2.values = ["https://fed.example.org"]` (the federated IdP issuer);
the Logger JWKS (`jwks.json`, per run) holds the federated IdP public key so R5 can be evaluated. No model, Logger,
Checker or jar was changed.

## Cells (5 runs each; from `runs/<cell>/checker-report.json`)
| cell | R7 (alg allowed) | R6 (not served if violated) | other codes |
|---|---|---|---|
| affected-26.6.3 conforming | pass 5/5 | pass 5/5 | none |
| affected-26.6.3 attack | fail 5/5 | **fail 5/5** | none besides constraint:R7, constraint:R6 |
| fixed-26.6.4 conforming | pass 5/5 | pass 5/5 | none |
| fixed-26.6.4 attack | fail 5/5 | pass 5/5 | constraint:R7 |

R6 is the separating requirement. R7 (the forged alg HS256 is not among the allowed algorithms) fails in **both**
attack cells because it is the same forged token on both releases; it does not separate the releases and is reported
only as such. On the affected release R5 (signature) is "not evaluable": the Logger cannot verify an HS256 token
against the RSA JWKS of the issuer, which is the honest outcome. The conforming runs violate nothing. This is the
first use of the presentation block on a token endpoint (`presentation.to = AS`): R6 correctly reads a 200 token
response as "served" and a 400 error response as denied, so no Checker change was needed.

## Files
`model.json`; `jwtlib.py` (RS256 via openssl, HS256 via stdlib hmac; no secrets); `driver.py` (recorder + forger);
`runs/<release>-<mode>-<n>/`: `config.json`, `jwks.json` (public key only), `events.jsonl` (assertion redacted;
`grep -c eyJ` = 0), `checker-report.json` (raw, capture path relative to `_rs-work`), `driver-summary.json`;
`results.json`. The RSA private key, client secret and admin passwords are not in the repo.

## Leftovers
Both containers, the realm, and the images `quay.io/keycloak/keycloak:26.6.3` and `:26.6.4` were removed at the end of
the case. Nothing left running.
