# Regression of the R11 (presented_token.iat) requirement

Change: `frontend/msc-logger-2/config/reference-token-presentation.json` gains R11 (`presented`, field `presented_token.iat`, `missing: fail`, presence only), and R6 `violated` lists R11. The shipped jar is unchanged (SHA-256 starts 1a3175d7).

Regression: the old and the new token model were run with the same Checker over the 961 captures under `_rs-work` that contain `presented_token.format`.

- Verdict changes on R6, or on any other constraint than R11: 0.
- R11 outcome: 340 pass, 621 not evaluable (no token presentation observed to the Client), 0 fail.

Consequence for GHSA-wxg7-w2v3-w38g (ZITADEL, CVE-2026-56664): the existing run folders for this advisory (`nr6/g7`) record the presentation at the IdP login (`/ui/login/login/jwt/authorize`), and the Checker reports "no token presentation to Client was observed" for those captures, so R11 is not evaluable there. The advisory remains NOT-DETECTED. A capture with a presentation to the Client's protected endpoint, with a token without `iat`, is needed to test the requirement.
