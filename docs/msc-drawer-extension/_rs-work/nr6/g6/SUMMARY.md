# nr6 g6 — Gitea and Cloudreve NOT-RUN advisories (group C4, presented-token scope)

All three run to a verdict with real artefacts (official Docker Hub images; shipped msc-logger-2.jar only,
SHA-256 1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d). 5 attack + 5 conforming runs per
release; every number is counted from the raw checker-report.json by harness/count.py. Detection criterion and
the 2026-12-13 decision applied.

| GHSA (CVE) | product | releases affected/fixed | attack reproduces? | MSC verdict | key counts |
|---|---|---|---|---|---|
| GHSA-9r5x-wg6m-x2rc (CVE-2026-28699) | gitea | 1.26.1 / 1.26.2 | yes (PATCH /api/v1/user/settings 200→403) | NOT-DETECTED | attack: all requirements not-evaluable 5/5 (token in HTTP Basic password = opaque) |
| GHSA-cp3q-vrj2-ghhh (CVE-2026-58444) | gitea | 1.26.4 / 1.27.0 | yes (GET /{u}/secretrepo 200+canary→403) | NOT-DETECTED | attack: all requirements not-evaluable 5/5 (token in HTTP Basic password = opaque) |
| GHSA-vgj4-345g-jcf8 (CVE-2026-54560) | cloudreve | 4.15.0 / 4.16.1 | yes ** (openid token: served→insufficient-scope) | NOT-DETECTED (caveat) | R8 not-evaluable 5/5 all cells; R6 fail 5/5 aff-attack, pass 5/5 fix-attack via R1/R2 (no aud/iss) |

## Why the two Gitea cases miss
The bypass sends the OAuth2 token in the HTTP Basic password (`base64(token:x-oauth-basic)` resp.
`base64(user:token)`). The shipped Logger takes the whole Authorization value as the presented token, so it is
an opaque base64 blob, not a readable JWT: in the attack cell R1-R10b and R6 are all not-evaluable, nothing is
violated 5/5 on the affected release. The only wire discriminator is the HTTP status (200 vs 403), which the
presentation model exposes only through R6, and R6 needs an evaluable violated token requirement to fire.

## Why Cloudreve is NOT-DETECTED with a caveat (**)
The attack is the advisory's attack and reproduces. But R8 (scope — the requirement that concerns this
advisory) is not evaluable because Cloudreve names its scope claim `scopes` while the shipped Logger reads
`scope`. R6 does separate the releases (fail 5/5 affected-attack, pass 5/5 fixed-attack), but only via R1/R2
(the Cloudreve OAuth token carries no aud/iss, so R1/R2 fail on every presentation and R6 fires wherever the
resource is served). The discriminating message constraint is R1/R2, not the scope requirement, so this is not
credited as a scope detection; full detail and the DETECTED-CAVEAT option in GHSA-vgj4-345g-jcf8/RESULTS.md.

## Model limit noted on all three
Gitea and Cloudreve OAuth access tokens carry no `aud` and no `iss`, so conforming runs violate R1/R2 (and
hence R6) on both releases. Reported as a model limit per CRITERION-DECISION, not as a case failure.

## Artefacts
- harness/ : gitea_run.py, cloudreve_run.py, make_model.py, count.py (no secrets; tokens/passwords kept in the
  scratchpad only, runs abort if a token/secret reaches events.jsonl).
- <GHSA>/model-<rel>.json, deployment-<rel>.json, runs/<rel>/<cell>/<n>/{config.json, events.jsonl,
  checker-report.json, driver-summary.json}, counts.txt, RESULTS.md.

Nothing left running; containers (gitea 1.26.1/1.26.2/1.26.4/1.27.0, cloudreve 4.15.0/4.16.1) and their pulled
images were removed after each case.
