# Conformance check with Clients built on third-party OIDC libraries

Material of the paragraph "Third-party Clients" (Section 6.3, Table 5) of the paper *MSC Drawer: Passive Conformance Testing of
Identity Management Protocols*. In the other live scenarios, the Client that decides whether to continue after a
suspicious callback is the test Client of `../msc-drawer-conformance-keycloak`, written by the authors. Here the Client
is built on a library developed by others, and only the code that routes `/login` and `/cb` to the library is ours:

| Client | Library | Who checks the `state` |
|---|---|---|
| `clients/authlib_client.py` | Authlib 1.9.11 (Flask integration) | the library |
| `clients/requests_oauthlib_client.py` | requests-oauthlib 2.0.0 | the library, if the application passes the stored value back (`OMIT_STATE=1`: it does not) |
| `clients/mozilla_django_oidc_client.py` | mozilla-django-oidc 5.0.2 (Django 6.1.4) | the library (`BASIC_AUTH=1`: client credentials in the `Authorization` header; default: in the body) |

The IdP is the Keycloak 26.4.0 of `../msc-drawer-conformance-keycloak`, with the same registered Client, the same
browser driver (`verify_flow.py`), the same configuration of Phases 1 and 2 (`config/oidc-keycloak-clients.json` is a
copy of `config/oidc-keycloak.json`), and the same reference model, unchanged.

## Setup and run

```
python3.12 -m venv .venv && .venv/bin/pip install authlib flask requests requests-oauthlib django mozilla-django-oidc
(cd ../msc-drawer-conformance-keycloak && docker compose up -d)     # Keycloak 26; test values in its .env
python3 evaluation/clients_eval.py          # 15 scenarios x 5 runs; --reuse recomputes from the recorded runs
```

`clients/common.py` writes, for each run, `runs/<run>/client.log`: one line for each token request that the library
sent (HTTP status only) and one line saying whether the callback completed or which exception it raised. This log is
the outcome of the run; it does not depend on MSC Logger or MSC Checker. The expected deviations are in
`evaluation/clients_eval.py` and were written before MSC Checker ran on these traces.

## Results

`evaluation/clients-results.md` (75 runs):

- C7 is reported exactly in the runs whose Client log shows a successful token request after a forged or removed
  `state`: 75/75. These are the ten runs of the application that does not pass the `state` to requests-oauthlib.
- T4 is reported missing exactly in the runs whose Client log shows no token request: 75/75.
- The reported deviations equal the expected ones in 65/75 runs. In the other ten, mozilla-django-oidc answers a
  callback without `state` or `code` with a redirection to its failure page, not with an error response, so the
  expected `Error` item is not reported; the other deviations are those expected.
- With its default configuration, mozilla-django-oidc sends the client credentials in the body of the token request:
  MSC Checker reports T4 as malformed, without `Authorization` (5/5 runs).

`python3 evaluation/browser_view.py` applies MSC Checker also to the browser-visible part of each trace, with the
browser-visible part of the model, and groups the runs by the resulting report (`evaluation/browser-view.md`):

- On the whole trace, T4 present or missing agrees with the Client log in 75/75 runs.
- On the browser-visible part, the report is the same for runs with and without a token request in 10 runs: the five
  in which mozilla-django-oidc rejects a callback without `state` with a redirection, and the five in which the
  application that omits the `state` continues. In the other 65 runs, the runs with the same report agree on the
  token request (in this corpus).

Limits: the routing code and the expected deviations were written by the authors; the IdP is Keycloak only; no library
continued after a suspicious callback by itself.
