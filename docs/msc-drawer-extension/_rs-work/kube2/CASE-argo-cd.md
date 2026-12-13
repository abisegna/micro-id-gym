# Argo CD — CVE-2023-22482 / GHSA-q9hr-j4rf-8fjc (JWT audience claim not verified)

Status: **DETECTED**. PoC (not a reconstruction): the real argocd-server, configured with OIDC, accepts a
token with a foreign audience on the affected release and rejects it on the fixed release.

- Advisory: `github.com/argoproj/argo-cd` affected `>=1.8.2,<2.3.14`, `>=2.4.0,<2.4.20`, `>=2.5.0,<2.5.8`,
  `>=2.6.0-rc1,<2.6.0-rc5`; fixed 2.3.14 / 2.4.20 / 2.5.8 / 2.6.0-rc5. Argo CD validates the token signature
  and issuer but NOT the `aud` claim, so it accepts tokens minted for another audience of the same provider.
- Releases run (2.5.x line): **affected v2.5.7** (in `2.5.0..<2.5.8`), **fixed v2.5.8** (first patched of that
  line). Official image `quay.io/argoproj/argocd`. Only the `argocd-server` image is swapped between cells;
  the OIDC configmap, RBAC and the in-cluster IdP are identical across both releases.

## Wiring
- Full official `install.yaml` of the tag applied to namespace `argocd`; all components except
  `argocd-server` + `argocd-redis` scaled to 0 (token validation lives entirely in the server).
- `argocd-cm` oidc.config: issuer = in-cluster IdP, clientID = `argocd-client` (the only allowed audience).
  `argocd-rbac-cm` policy.default = `role:readonly`, so any token the server *accepts* can `GET
  /api/v1/applications` (-> 200); a token the server *rejects* gets 401. Server run with `server.insecure`
  (plain HTTP) so the passive proxy can record it.
- The id_token is presented as `Authorization: Bearer` to `GET /api/v1/applications` through the MSC Logger
  proxy. presentation.to = Client, aud = [argocd-client], iss = the IdP.

## Runs (raw checker-report.json)
- conforming (aud=argocd-client, valid sig/iss/time): both releases 200, R1-R6 all pass, 5/5.
- attack (aud=foreign, valid sig/iss/time — the advisory condition): R1 fail (aud) in both cells.
  - affected v2.5.7: served **200**, **R6 fail 5/5**.
  - fixed v2.5.8: rejected **401** ("invalid session: failed to verify the token"), **R6 pass, fail 0/5**.
- R5 (signature) passes in the attack too, confirming the token was validly signed by the trusted issuer and
  the only defect is the audience — exactly the advisory.
