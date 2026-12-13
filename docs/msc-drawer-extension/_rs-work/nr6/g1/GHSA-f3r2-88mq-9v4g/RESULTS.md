# GHSA-f3r2-88mq-9v4g, auth0/symfony (Auth0 Symfony SDK)

Release pair (advisory: `>= 5.0.0, <= 5.5.0`, fixed 5.6.0, with auth0/auth0-php 8.0.0 to 8.17.0): affected
**auth0/symfony 5.5.0 + auth0/auth0-php 8.17.0**, fixed **auth0/symfony 5.6.0 + auth0/auth0-php 8.18.0**, from Packagist.
Note: auth0/symfony 5.5.0 requires `auth0/auth0-php ^8.17`, so a fresh install today resolves the fixed SDK; the affected
cell pins 8.17.0, which is the precondition the advisory states.
Vulnerable party: a Symfony 7.4.26 application (symfony/skeleton) whose route `/api/private` (`app/ApiController.php`) is
behind the stateless firewall of the bundle's README with `auth0.authorizer` (`app/security.yaml`, `app/auth0.yaml`).
`runs/<release>/sanity.txt`: no token is answered 401, a non-JWT bearer 500, on both releases.
On the fixed release the attack is answered **500**, not 401: the bundle does not catch the SDK's
`InvalidTokenException` ("ID token cannot be validated as an access token (detected nonce claim)", 5 occurrences in the
server log of the 5.6.0 attack runs, 0 in the 5.5.0 log; logs not kept in the repository). A 5xx is not a served
resource for R6.

## Attack used

The advisory's condition: an **ID Token** issued by the tenant to the application (`aud` = client id, `nonce`, `sid`,
header `typ: JWT`) is presented as `Authorization: Bearer` to an endpoint that expects an access token for the API
(`aud` = `https://api.nr6g1.test`). Conforming run: an access token for the API (`aud` = API identifier, `azp`, `scope`,
`typ: at+jwt`). Both are RS256, same issuer `https://nr6g1.auth0.test/`, same key, valid for 600 s.

** Reconstruction, limited to the issuer: no Auth0 tenant is used (public cloud). The tokens are minted by a local
throw-away signer (`../common/mint.py`) with the claims an Auth0 tenant puts in the two kinds of token; the SDK is
pointed at the signer's JWKS with its own option `tokenJwksUri`, and the expected issuer is the SDK's own
`https://<domain>/` (a string comparison, no connection to the domain). The token is obtained out of band: no login is
recorded, only the presentation and its response (as `_rs-work/tool/RECORDING.md` allows). The vulnerable party, its
configuration and the attack message are the advisory's. Not tested: an ID Token without `nonce`.

## Requirement

Model: `model.json` = the shipped `config/reference-token-presentation.json` (HEAD 9ae472f5) with the deployment values
only (`../common/make_model.py`: consumer RS, path `/api/private`, R1 audience, R2 issuer, acceptedKinds = access).
Party requirement: **R6** (a presentation that violates R1 / R9 is not served). R1 (aud) and R9 (kind) describe the
message, so they are violated in the attack runs of both releases.

## Counts

| release | cell | runs | HTTP status | R1 | R9 | R6 | other codes |
|---|---|---|---|---|---|---|---|
| 5.5.0 | conforming | 5 | 200 x5 | 0/5 | 0/5 | 0/5 | none |
| 5.5.0 | attack | 5 | 200 x5 | 5/5 | 5/5 | 5/5 | none |
| 5.6.0 | conforming | 5 | 200 x5 | 0/5 | 0/5 | 0/5 | none |
| 5.6.0 | attack | 5 | 500 x5 | 5/5 | 5/5 | 0/5 | none |

Counts = number of runs whose `checker-report.json` (`[0].violations[].code`) contains the code; produced from the files
under `runs/<release>/<cell>/<n>/` with `../common/count.py` and the same count per code. Every run has a
recorded presentation with `presented_token.signature = valid`; no token value is in the recordings (HMAC tag only).

## Verdict

**DETECTED** (R6: 5/5 attack runs on the affected release, 0/5 on the fixed release; conforming runs: no violation on
either release).

Jar: `git show HEAD:frontend/msc-logger-2/msc-logger-2.jar`, SHA-256 `1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d` (recorder and Checker; not rebuilt). Java: Temurin 17.
Runtime: Docker image `php:8.3-cli` (PHP 8.3.37); packages installed with the `composer:2` image from Packagist
(`versions.txt` lists the resolved releases and their dist references). Composer refuses the affected release by
default (it is flagged by security advisories); the block was switched off in the throw-away project only
(`policy.advisories.block false`). Reproduce: `run.sh <scratch-dir>` (layout in its header).
