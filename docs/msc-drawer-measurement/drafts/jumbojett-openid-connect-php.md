# DRAFT, NOT SENT. For the authors' decision only.

## Client and version
jumbojett/openid-connect-php v1.0.2 (Composer, PHP 8.5; lock in `clients/jumbojett-openid-connect-php/app/`).

## Configuration
Minimal PHP app written by us around `OpenIDConnectClient::authenticate()`, default settings except provider URL, client id and secret. Whether this is a default or a configuration chosen by us: the Client was configured by us following its
documentation; no setting related to `state` was changed.

## What the code does
`authenticate()` (src/OpenIDConnectClient.php at v1.0.2) calls `requestTokens($code)` (L311) before comparing the
`state` (L322-L324, exception "Unable to determine state").

## Local reproduction
Keycloak 26.4.0 (local container), realm `msc-study`, confidential client. Harness: `evaluation/measure_eval.py`
(commit of the measurement), 4 scenarios x 5 runs:

```
python3 evaluation/measure_eval.py --run --only jumbojett-openid-connect-php
```

Scenarios `state-forged` (the `state` of the authorization response replaced) and `state-removed` (parameter dropped),
applied by the browser driver between the IdP and the Client.

## Observed
In 5/5 runs with a forged `state` and 5/5 with the `state` removed, Keycloak logged an accepted CODE_TO_TOKEN event;
the library then raised "Unable to determine state" and the login was NOT completed (401). The code is redeemed before
the check, so the check still blocks the login; the effect is that a code presented with a wrong `state` is consumed
and tokens are obtained by the Client before rejection. We do not claim a login CSRF.

Runs: `runs/jumbojett-openid-connect-php-state-forged-1..5`, `runs/jumbojett-openid-connect-php-state-removed-1..5` (trace `events.jsonl`, IdP log `idp-events.json`,
browser log). MSC Checker reported C7 in 5/5 and 5/5 of these runs.

## What is NOT claimed

- No test against any deployment other than the local one described here; no user or third-party system was involved.
- No claim about other versions, other configurations or other Identity Providers.
- Keycloak accepted the authorization code in every run; the result concerns the order of the checks in the Client,
  not the IdP.
- The trace was recorded through MSC Logger (a recording proxy); the outcome is read from the Keycloak event log and
  from the HTTP answers of the Client, not from MSC Checker alone.
