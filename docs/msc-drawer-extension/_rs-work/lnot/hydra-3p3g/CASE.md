# hydra - GHSA-3p3g-vpw6-4w66 / CVE-2020-5300 - DETECTED (I19) **

- Advisory field: `github.com/ory/hydra` affected `< 1.4.0`, first patched `1.4.0`.
- Releases run: official images `oryd/hydra:v1.3.2` (affected) and `oryd/hydra:v1.4.1` (fixed). Docker Hub has no
  `v1.4.0` tag (tags of the 1.4 line start at v1.4.1), so the first published image of the fixed range was used.
- Deployment: one container per release, `DSN=memory`, one `private_key_jwt` client created through the admin
  API with a throw-away RSA key (kept outside the repository). The driver accepts hydra's login and consent
  challenges through the admin API, so no interactive page is involved.
- Model: shipped `reference-oidc-idp-code.json` (HEAD) with the redirect URI of this deployment in C1 / I1
  (`model.json`). Jar: copy of the HEAD jar, SHA-256 prefix `6ae59d5a414ac834` (HEAD 637b5188).
- Capture: the authorization request that hydra answers with the code (last hop of hydra's login/consent
  redirect chain; the earlier hops are addressed to the login/consent application and were sent directly) and
  the token requests.
- Conforming: one authorization-code flow, fresh `jti` in the `client_assertion`.
- Attack (**, reconstruction): the advisory shows the replay of one `client_assertion` on `client_credentials`
  requests; the shipped model is the authorization-code flow, so the same condition (jti not checked for
  uniqueness) is reproduced with two codes of one session and the SAME `jti` on both token requests.

Raw verdict (`runs/*/checker-report.json`):

| cell | I19 violated | other violation codes |
|---|---|---|
| affected attack | 5/5 | unexpected:duplicate:* (two flows in one capture) |
| fixed attack | 0/5 (second token request answered 400 `jti_known`) | unexpected:duplicate:*, unexpected:Error |
| affected conforming | 0/5 | none |
| fixed conforming | 0/5 | none |

Files: `run_case.sh`, `run_hydra.py`, `model.json`, `runs/`.
