# Kiali — CVE-2021-20278 / GHSA-ggjr-2f7v-vhq4 (OpenID authentication bypass)

Status: **DETECTED**. PoC (not a reconstruction): the real Kiali OpenID implicit-flow endpoint accepts a
forged id_token on the affected release and rejects it on the fixed release.

- Advisory: `github.com/kiali/kiali` affected `<1.31.0`, fixed 1.31.0. With auth strategy `openid`, the
  implicit flow, and RBAC disabled, Kiali does not validate the id_token (it assumed the cluster would), so an
  attacker can authenticate with an invalid token.
- Releases run: **affected v1.30.0**, **fixed v1.31.0**. Official image `quay.io/kiali/kiali`. Only the Kiali
  image is swapped; config identical (`auth.strategy=openid`, `openid.disable_rbac=true`,
  `issuer_uri` = in-cluster IdP, `client_id=kiali-client`).
- Source confirms the defect: in `handlers/authentication.go`, v1.30.0 skips token validation entirely when
  `DisableRBAC` is true; v1.31.0 adds `business.ValidateOpenTokenInHouse` on that branch (checks iss, aud,
  alg==RS256, iat/exp and the signature).

## Wiring
- Kiali deployed in namespace `kiali` with a cluster-admin service account (so it starts without Istio; the
  `/api/authenticate` path never touches Istio). NodePort -> host 12011.
- The id_token is posted as the form param `id_token` to `POST /api/authenticate`, with the matching CSRF
  `state` and the `kiali-token-openid-nonce` cookie, through the MSC Logger proxy. The nonce/state are
  computed directly (we control the throwaway `login_token.signing_key`), reproducing the implicit-flow
  callback exactly; only the id_token is forged, which is the attacker capability the advisory describes.
  presentation.to = Client, aud = [kiali-client], iss = the IdP.

## Runs (raw checker-report.json)
- conforming (properly RS256-signed token, correct iss/aud/nonce): both releases 200, R1-R6 all pass, 5/5.
- attack (token re-signed so the signature is invalid under the issuer JWKS; iss/aud/time correct): R5 fail
  (signature) in both cells.
  - affected v1.30.0: session issued, served **200**, **R6 fail 5/5** (bypass: forged token accepted).
  - fixed v1.31.0: rejected **403** ("the OpenID token was rejected"), **R6 pass, fail 0/5**.
- An `alg=none` unsecured-JWT token is also accepted by v1.30.0 and rejected by v1.31.0 (checked manually;
  the recorded 5/5 attack cells use the forged-signature token to isolate R5).
