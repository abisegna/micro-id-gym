# GHSA-j2vm-wrq3-f7gf (CVE-2025-68129), auth0/auth0-php

Release pair (advisory: `>= 8.0.0, < 8.18.0`, fixed 8.18.0): affected **8.17.0**, fixed **8.18.0**, both from Packagist.
Vulnerable party: a resource server (`app/index.php`) that validates the bearer token with the SDK only
(`Auth0::getBearerToken`, strategy `api`, `domain`, `clientId`, `audience`, `tokenJwksUri`).
Cause seen in the sources: 8.17.0 `src/Token.php` adds the client id to the accepted audiences for every token type;
8.18.0 rejects an access-token validation of a token with a `nonce` and adds the client id only if no audience is configured.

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
| 8.17.0 | conforming | 5 | 200 x5 | 0/5 | 0/5 | 0/5 | none |
| 8.17.0 | attack | 5 | 200 x5 | 5/5 | 5/5 | 5/5 | none |
| 8.18.0 | conforming | 5 | 200 x5 | 0/5 | 0/5 | 0/5 | none |
| 8.18.0 | attack | 5 | 401 x5 | 5/5 | 5/5 | 0/5 | none |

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
