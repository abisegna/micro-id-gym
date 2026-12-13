# B1 (second product), Open WebUI token exchange accepts a token issued to any client (GHSA-rq84-p6rr-vf89, CVE-2026-70482)

Verdict: **DETECTED** (R6 with R10: 5/5 attack runs on 0.10.2, 0/5 on 0.11.0; the 10 conforming runs report no
violation). Numbers in `verdicts.txt`, computed from `runs/*/checker-report.json`. Reference jar HEAD 6ae59d5a
(SHA-256 in each `runs/*/jar.sha256`). No model change: the R10/R10b requirement committed in B1 is reused.

This is the case that rs-aud2/case2 marked NOT RUNNABLE because the token is in a JSON body; the shipped Logger now
reads JSON body fields (`presentedTokens.json`), so it is runnable.

- Releases: `ghcr.io/open-webui/open-webui` 0.10.2 (affected) and 0.11.0 (fixed), with `ENABLE_OAUTH_TOKEN_EXCHANGE=True`.
  0.11.0 also gets `OAUTH_TOKEN_EXCHANGE_TRUSTED_CLIENT_IDS=openwebui` (the fix is opt-in, per the advisory).
- Provider: own Keycloak realm `owui` (container msc-bc-kc3). Client `openwebui` is the deployment's trusted client;
  `other-app` is a second client of the same realm. The low-privilege account alice is created once by an OAuth login
  (the endpoint does not create users). All containers run on msc-bc-net.
- Logger: the presented token is `POST /api/v1/auths/oauth/oidc/token/exchange` with body `{"token": "..."}`, read via
  `presentedTokens.json=["token"]`, actor Client (open-webui). Model: shipped `reference-token-presentation.json` with
  `authorizedParties=["openwebui"]`, R1=`owui-api`, R2=the realm issuer (model.json).
- Conforming run: a provider access token minted for `openwebui` (azp=openwebui). Attack run (the advisory's): a token
  of the same realm and user minted for `other-app` (azp=other-app); both carry aud=`owui-api` (an audience mapper on
  both clients), so the two tokens differ only in azp and R1/R2 pass on both.
- 0.10.2 answers the attack 200 and issues alice's (admin) session; 0.11.0 answers 403. R10 fails on the attack of both
  releases (the token on the wire is the same); R6 (not served) separates them.

## Caveats
- The account-takeover target is alice, whose sub is stable across clients in Keycloak (the advisory's precondition).
- R10 rests on a SHOULD; it is evaluated only where the deployment declares `authorizedParties`.
