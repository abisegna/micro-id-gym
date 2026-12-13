# GHSA-7hh9-gp72-wh7h, auth0/login (Auth0 Laravel SDK)

Release pair (advisory: `>= 7.0.0, < 7.20.0`, fixed 7.20.0, with auth0/auth0-php 8.0.0 to 8.17.0): affected
**auth0/login 7.19.0 + auth0/auth0-php 8.17.0**, fixed **auth0/login 7.20.0 + auth0/auth0-php 8.18.0**, from Packagist.
Note: auth0/login 7.19.0 requires `auth0/auth0-php ^8.17`, so a fresh install today resolves the fixed SDK; the affected
cell pins 8.17.0, which is the precondition the advisory states. The wrapper sources differ only in the version constant
and the dependency constraint.
Vulnerable party: a Laravel 12.77.0 application whose route `/api/private` (`app/api.php`) is protected by the package's
guard `auth:auth0-api` (driver `auth0.authorizer`), package configuration published unchanged, settings from the
environment (`app/env.example`). `runs/<release>/sanity.txt`: no token and a non-JWT bearer are answered 401 on both releases.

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
| 7.19.0 | conforming | 5 | 200 x5 | 0/5 | 0/5 | 0/5 | none |
| 7.19.0 | attack | 5 | 200 x5 | 5/5 | 5/5 | 5/5 | none |
| 7.20.0 | conforming | 5 | 200 x5 | 0/5 | 0/5 | 0/5 | none |
| 7.20.0 | attack | 5 | 401 x5 | 5/5 | 5/5 | 0/5 | none |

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

A first batch of 20 runs was discarded and not counted: the package configuration had not been published, the guard was undefined and every request was answered 500 (set-up error, both releases).
