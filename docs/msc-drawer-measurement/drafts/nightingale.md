# DRAFT, NOT SENT. For the authors' decision only.

## Client and version
Nightingale v9.4.0 (image `flashcatcloud/nightingale`, digest in `clients/nightingale/client.json`).

## Configuration
Generic OIDC login configured by us as documented (`[SSO.OIDC]` settings, see `clients/nightingale/SETUP.md`); Redis and MySQL services as in the documentation. Whether this is a default or a configuration chosen by us: the Client was configured by us following its
documentation; no setting related to `state` was changed.

## What the code does
`Callback` (pkg/oidcx/oidc.go at tag v9.4.0) exchanges the authorization code (L196, token request L228) before looking
up the `state` in Redis; a missing or unknown `state` is only logged (L201-L204) and the session is then issued
(center/router/router_login.go L337-L356).

## Local reproduction
Keycloak 26.4.0 (local container), realm `msc-study`, confidential client. Harness: `evaluation/measure_eval.py`
(commit of the measurement), 4 scenarios x 5 runs:

```
python3 evaluation/measure_eval.py --run --only nightingale
```

Scenarios `state-forged` (the `state` of the authorization response replaced) and `state-removed` (parameter dropped),
applied by the browser driver between the IdP and the Client.

## Observed
In 5/5 runs with a forged `state` and 5/5 runs with the `state` removed, Keycloak logged an accepted CODE_TO_TOKEN
event for the Client and the callback answered 200 with a session for the test user (the protected page then answered
with the user). The `state` therefore does not bind the authorization response to the browser that started the login:
an attacker who obtains an authorization code for their own account could log a victim in to the attacker's account
(login CSRF, RFC 6749 §10.12, RFC 9700 §4.7).

Runs: `runs/nightingale-state-forged-1..5`, `runs/nightingale-state-removed-1..5` (trace `events.jsonl`, IdP log `idp-events.json`,
browser log). MSC Checker reported C7 in 5/5 and 5/5 of these runs.

## What is NOT claimed

- No test against any deployment other than the local one described here; no user or third-party system was involved.
- No claim about other versions, other configurations or other Identity Providers.
- Keycloak accepted the authorization code in every run; the result concerns the order of the checks in the Client,
  not the IdP.
- The trace was recorded through MSC Logger (a recording proxy); the outcome is read from the Keycloak event log and
  from the HTTP answers of the Client, not from MSC Checker alone.
