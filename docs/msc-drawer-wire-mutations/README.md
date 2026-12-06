# Mutation operators applied on the wire

In `../msc-drawer-conformance-keycloak/evaluation/mutate.py` the mutation operators edit recorded traces. Here the same
operators change the messages while the login runs, on Keycloak 26.4.0 with the test Client, so that MSC Logger
captures the changed message and the parties react to it.

- Requests of the browser (T1, T3) are changed by the browser driver, `wire_flow.py`.
- The token request (T4) is changed by mitmproxy between the Client and the Client listener of MSC Logger.
- The responses of the IdP (T2, T5) are changed by mitmproxy between MSC Logger and Keycloak.

`wire_addon.py` is the mitmproxy addon. The logger configuration is that of the Keycloak evaluation with the port of
the IdP changed to that of the reverse proxy (8090); the reference model and MSC Checker are unchanged.

`evaluation/wire_eval.py` fixes, before the runs, the primary deviations of each operator: those that the operator
itself causes. The reactions of the parties add other deviations (for instance, an error response of the IdP to a
changed token request), which are recorded but not predicted. Of the 27 operators of `mutate.py`, 23 are applied; the
four swaps of consecutive messages have no equivalent on the wire. `swap-T5-id_token` is new and replaces the ID Token
of the token response with that of the previous login (model with the constraint C8).

This file and the scripts were committed before the first run of MSC Checker on these traces; the set-up was tested
with `--smoke`, which prints only the logs of the browser driver and of the Client.

```
python3 evaluation/wire_eval.py       # 25 conditions x 5 runs; --reuse recomputes from the recorded runs
```

## Results

`evaluation/wire-results.md` (125 runs): the five unchanged logins through the chain of proxies raise no alert. MSC
Checker reports the primary deviations in 115 of the 120 mutated runs, i.e., for 23 of the 24 operators in all five
runs. The exception is `insert-anomalous`: the GET request to the token endpoint is not reported as an anomalous
message, as predicted, but as a second, malformed token request (`malformed:T4`, `unexpected:duplicate:TokenRequest`),
so the message is reported, with items other than the predicted one. The last column of the table lists the
deviations that follow from the reactions of the parties, e.g., the error response of the IdP to a changed token
request and the missing token response. `swap-T5-id_token` is a violation of C8 produced on the wire.

MSC Checker and the configuration were not changed after these runs.

## The passive scanner of OWASP ZAP on the same logins

`python3 evaluation/zap_baseline.py` repeats the logins with ZAP 2.11.1 as the proxy of the browser driver and of the
test Client, in place of MSC Logger, and collects the alerts of its 33 passive scan rules; no active scan is run
(`evaluation/zap-baseline.md`). The five unchanged logins raise 17 types of alert (name and path), on cookies, headers,
and values in URLs. For 22 of the 24 operators, the login raises no type of alert that the unchanged logins do not
raise. For two (`drop-T4-authorization`, `move-T4-code-query`) it raises one, "Timestamp Disclosure - Unix" on a page
of the IdP, which does not concern the changed token request. As expected, a scanner that inspects one message at a
time and has no model of the flow reports none of the deviations. ZAP 2.11.1 is the version installed on the test
machine, not the latest one.
