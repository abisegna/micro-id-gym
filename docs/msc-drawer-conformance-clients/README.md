# Conformance check with Clients built on third-party OIDC libraries

Material of the paragraph "Third-party Clients" (Section 6.3, Table 5 and Table S8) of the paper *MSC Drawer: Passive Conformance Testing of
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

## The same scenarios on Dex, with expectations committed before the runs

`IDP=dex` runs the 15 scenarios on the Dex 2.41.1 of `../msc-drawer-conformance-dex` (logger configuration
`config/oidc-dex-clients.json`, runs in `runs-dex/`), with the reference model unchanged:

    IDP=dex python3 evaluation/clients_eval.py
    IDP=dex python3 evaluation/browser_view.py
    IDP=dex python3 evaluation/callback_response.py

The scenarios and their expected deviations were committed (commit a6a5832, "Pre-registration") before any run of MSC
Checker on Dex with these Clients; only one conforming login per library had been made, to verify the setup, without
MSC Checker. The expectations are those of Keycloak with one amendment learned there: mozilla-django-oidc answers a
callback without `state` or `code` with a redirection, so no Error response is expected in those runs.

Results (`evaluation/clients-dex-results.md`): C7 is reported exactly when the Client log shows a successful token
request after a forged or removed state (75/75), T4 is missing exactly when the log shows no token request (75/75), and
the reported deviations equal the expected ones in 75/75 runs. On the browser-visible part (`browser-view-dex.md`) the
result is that of Keycloak: the report is the same for mozilla-django-oidc with the state removed (rejected) and for
the application that omits the state (continued), ten runs.

## Response of the Client to the callback

`evaluation/callback_response.py` asks whether the browser traffic tells the outcome beyond the report of MSC Checker:
it compares the response of the Client to the callback (status code or redirection target) with the token request in
the Client log. On both IdPs the response determines the token request in 75/75 runs (`callback-response.md`,
`callback-response-dex.md`): 200 or a redirection to the success page when a token request was sent, 400 or a
redirection to the failure page otherwise. The two pages are those of our routing code, so reading the outcome this
way requires knowing the application; the reference model, which describes the protocol, cannot use them.
