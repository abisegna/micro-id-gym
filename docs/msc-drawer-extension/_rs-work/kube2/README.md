# kube2 — the two Kubernetes presented-token cases run on a local kind cluster

Two advisories that were previously NOT-RUN (obstacle D3: "needs a Kubernetes cluster") are run here on a
local single-node `kind` cluster (control-plane node image `kindest/node:v1.31.0`), with the official product
images, the shared RS Logger/Checker jar (`../tool/msc-logger-2-rs.jar`,
SHA-256 `ee290aac6c4f1136…`, unchanged), and the shipped presented-token requirements R1-R6. The cluster was
created only for this run and deleted afterwards. Ports 12000-12049 only (NodePort 30080->12010 argo,
30081->12011 kiali, proxy 12020).

Class A: no shipped model / Logger / Checker / jar was modified. The model used per case is the shipped
presented-token model (R1 aud, R2 iss, R3 time, R4 alg!=none, R5 signature, R6 notServedIfViolated), with
only the deployment values (aud, iss, paths) set, exactly as `../tool/models/README.md` prescribes.

## Detection criterion (CRITERION-DECISION.md)
The advisory's party-side requirement is **R6** (`notServedIfViolated`): the party must not serve the resource
in answer to a presentation that violates one of R1-R5. R6 must be violated 5/5 on the affected-release attack
and 0/5 on the fixed-release attack; conforming runs violate nothing. The message constraint of each advisory
(R1 aud for argo-cd; R5 signature for kiali) is violated in both attack cells by construction (the attacker
did send that token); R6 is what separates affected from fixed. Verdict taken only from each run's raw
`runs/<case>/<run>/checker-report.json`.

## In-cluster OIDC provider
A throwaway RSA keypair is generated at run time (`idp_tool.py`; the private key `idp_key.pem` is NOT kept in
the repo). A 15-line static server (`serve.py`) publishes the OIDC discovery doc and the public JWKS
(`disco.json`, `jwks.json`) in-cluster at `http://oidc-idp.argocd.svc.cluster.local:5556`. Tokens are minted
on the host with chosen iss/aud/alg/signature. The Logger verifies signatures against the same public JWKS.

## Results (R6 from raw checker-report.json; 5 runs per cell)

| Case | GHSA / CVE | affected / fixed | affected-attack R6 | fixed-attack R6 | conforming (both) | Status |
|---|---|---|---|---|---|---|
| Argo CD | GHSA-q9hr-j4rf-8fjc / CVE-2023-22482 | v2.5.7 / v2.5.8 | fail 5/5 (served 200, R1 aud violated) | fail 0/5 (401 rejected) | 0 violations 5/5 | DETECTED |
| Kiali   | GHSA-ggjr-2f7v-vhq4 / CVE-2021-20278 | v1.30.0 / v1.31.0 | fail 5/5 (served 200, R5 sig violated) | fail 0/5 (403 rejected) | 0 violations 5/5 | DETECTED |

See `CASE-argo-cd.md`, `CASE-kiali.md`.

## Token redaction
No run writes a raw JWT to disk: `metadata.presented_token` holds the Logger's HMAC tag plus the carrier
location; the claims (iss/aud/alg/time/signature) are recorded, the token value is not. A grep for the JWT
header prefix across `runs/*/*/events.jsonl` finds nothing.
