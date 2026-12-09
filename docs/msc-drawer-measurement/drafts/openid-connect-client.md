# DRAFT, NOT SENT. For the authors' decision only.

## Client and version
openid_connect_client 0.1.6 (RubyGems, Ruby 3; Gemfile.lock in `clients/openid-connect-client/app/`).

## Configuration
Minimal Sinatra app written by us as in the README (the app keeps `oidc.state` in its session). Whether this is a default or a configuration chosen by us: the Client was configured by us following its
documentation; no setting related to `state` was changed.

## What the code does
The token request is sent (L456-L466) before the `state` is compared (L480-L482, "Unable to determine state.").

## Local reproduction
Keycloak 26.4.0 (local container), realm `msc-study`, confidential client. Harness: `evaluation/measure_eval.py`
(commit of the measurement), 4 scenarios x 5 runs:

```
python3 evaluation/measure_eval.py --run --only openid-connect-client
```

Scenarios `state-forged` (the `state` of the authorization response replaced) and `state-removed` (parameter dropped),
applied by the browser driver between the IdP and the Client.

## Observed
In 5/5 runs with a forged `state` and 5/5 with the `state` removed, Keycloak logged an accepted CODE_TO_TOKEN event;
the library then raised "Unable to determine state" and the login was NOT completed. Note also that the conforming
login does not complete with Ruby 3 (the ID Token signature check calls a method Ruby 3 no longer has), so this
version may be unused in practice. We do not claim a login CSRF.

Runs: `runs/openid-connect-client-state-forged-1..5`, `runs/openid-connect-client-state-removed-1..5` (trace `events.jsonl`, IdP log `idp-events.json`,
browser log). MSC Checker reported C7 in 5/5 and 5/5 of these runs.

## What is NOT claimed

- No test against any deployment other than the local one described here; no user or third-party system was involved.
- No claim about other versions, other configurations or other Identity Providers.
- Keycloak accepted the authorization code in every run; the result concerns the order of the checks in the Client,
  not the IdP.
- The trace was recorded through MSC Logger (a recording proxy); the outcome is read from the Keycloak event log and
  from the HTTP answers of the Client, not from MSC Checker alone.
