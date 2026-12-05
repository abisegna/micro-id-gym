# Holdout: manual traces annotated before the check

Traces recorded by hand in a browser, on the Keycloak 26 deployment of `../msc-drawer-conformance-keycloak`, and
checked once with MSC Checker and reference model frozen for the round (`<round>/checker/`, hashes in
`<round>/checker/SHA256SUMS`).

## Rounds
- `round-1`: MSC Checker a62743d; two conforming manual logins (h01, h02), annotated `none`. MSC Checker reported
  `unexpected:anomalous` on both: the visit to the home page of the Client, an endpoint outside the Endpoint List,
  was treated as an unauthorized transition (alert/no-alert agreement 0 of 2; same violated constraints 2 of 2).
  Results kept as they are in `round-1/results.md`.
- After round 1, MSC Checker was changed (commit 672f470): an unlabeled event whose only anomaly is an endpoint
  outside the Endpoint List, and which carries no state, code, token, error or client secret, is auxiliary. All
  evaluations on recorded traces gave the same results as before the change (mutations, baselines, live runs over
  HTTP and HTTPS, fidelity, concurrency, adversarial cases, Keycloak 7, Dex replay).
- `round-2`: MSC Checker 672f470, 30 new traces, 9 conforming and 21 with a deviation (r2-01 recorded by the user in Chrome with `capture.sh`; r2-02 to r2-30
  recorded by the agent in the browser pane of the desktop app with `agent/capture.sh`, which routes the pane through
  the unchanged logger with `agent/shim.py`), annotated by the agent before the check. Alert/no-alert agreement 30 of 30;
  same violated constraints 19 of 30; all findings equal 14 of 30. MSC Checker checked only the first occurrence of
  each transition: repeated or edited messages were reported as duplicates but not checked, so C1, C3, C4, C7 and
  field deviations carried by a repetition were missed; an authorization request edited in the browser with a new
  state opened a session of its own.
- After round 2, MSC Checker was changed (commit b3902f2): repeated occurrences are checked like the first one, and
  an authorization request with a state that the Client never issued stays in the session in progress. All
  evaluations on recorded traces gave the same results as before. Rechecked with this version, the round-2 traces
  (already seen, not a validation) agree on the violated constraints in 24 of 30; the six differences are the
  conventions below, which the round-2 annotations did not follow.
- `round-3`: MSC Checker b3902f2, 30 new traces recorded by the agent in the browser pane (10 conforming, 20 with a
  manual deviation), annotated with the conventions below before the check. Alert/no-alert agreement 29 of 30; same
  violated constraints 30 of 30; all findings equal 29 of 30 (93 findings expected and reported, 1 reported and not
  expected, 0 missed). The disagreement is a false alarm: a reload of the login page of Keycloak repeats the
  authorization request with the header Cache-Control: max-age=0, so the repetition does not have the same metadata
  and is reported as unexpected:duplicate:AuthRequest instead of being accepted as a retry. Not fixed: a change would
  need a new round on new traces. Alert/no-alert confusion matrix: 20 true positives, 9 true negatives, 1 false
  positive, 0 false negatives.
- After round 3, the retry was changed (commit 9ae6822): a repetition of the authorization request is a retry when it
  has the same values of the fields that the model uses for T1, so that a header added by a reload is ignored. All
  evaluations on recorded traces gave the same results as before. Rechecked with this version, the round-3 traces
  (already seen, not a validation) agree on all 30 at every level; the round-2 traces on alert in 30, constraints in
  24, all findings in 17. No round tests this version prospectively.

## Annotation conventions (fixed before round 3)
- T1 in C2, C3 and C6 is the authorization request issued by the Client (the one its redirection carries); a request
  edited in the browser is a repetition of T1, checked like T1 (fields, values, C1).
- An equality constraint is violated when its field is missing from the message while the field it is compared with
  is present (e.g., a callback without code violates C4).
- A message repeated in the same login is `unexpected:duplicate:<label>`, and is checked like the first occurrence.
- A login that does not complete lacks the transitions it never reached (`missing:Tn`).
- Pages outside the protocol (home page, logout pages, internal pages of the login form) are not deviations.

None of the holdout traces was used to develop or tune the logger, the labeling rules, the model
or MSC Checker, and none comes from the scripted driver or the mutation operators.

## Rules
1. MSC Checker and the model are frozen: `evaluate.py` refuses to run if their hashes change. No change to the
   logger, the configuration, the model or MSC Checker is made between the first capture and the evaluation.
2. Each trace is annotated in `<round>/annotations.csv` right after its capture, from what was done in the browser and from
   the definitions of the model (Table 3 of the paper), without running MSC Checker or opening the trace in the web app.
3. `evaluate.py` runs once, after all traces are annotated. It records the SHA-256 of `annotations.csv`. An
   annotation is not changed after the evaluation; disagreements are analyzed and reported as they are.
4. Every trace recorded is evaluated: no trace is discarded after the check.

## Recording a trace
```
cd ../msc-drawer-conformance-keycloak && docker compose up -d && cd -
./capture.sh r2-01                        # Client with default settings
./capture.sh r2-02 "CHECK_STATE=0"        # Client that does not check the state
./annotate.sh                             # annotate the new traces right away
```
Traces go to `round-2/traces/` (set `HOLDOUT_ROUND` for another round). A clean Chrome profile opens with all traffic sent through the logger. Start the login at
`http://localhost:5050/login`, use the test user in `../msc-drawer-conformance-keycloak/.env`, do the actions of the
trace, then press Enter in the terminal.

## Annotation (one row per trace)
`id,client_settings,actions,expected_findings,annotated_at`

`expected_findings`: the codes that a correct check must report, separated by `;`, or `none`:

| Code | Meaning |
|---|---|
| `constraint:C1` … `constraint:C7` | constraint violated (Table 3 of the paper) |
| `missing:T2` … `missing:T5` | transition of the model never observed in the login |
| `field:T3.state` | transition observed but lacking a required field |
| `value:T1.response_type` | field with a value other than the required one |
| `unexpected:Error` | an error response of the AS or of the Client |
| `unexpected:duplicate:Callback` | a transition repeated in the same login |
| `unbound:Callback` | a transition whose login cannot be determined (several logins open, no state or code) |

The evaluation reports three levels of agreement: alert or no alert; the same violated constraints C1-C7; all
findings equal. The first two do not require predicting the fine-grained codes.

## Suggested traces (aim for at least 30, about one third conforming)
Choose and vary them freely; they are suggestions, not a script.
- conforming login; login after a wrong password; login with the Keycloak session already open (no login form);
- `state` changed by hand in the address bar of the callback, Client with and without `CHECK_STATE=0`;
- `state` or `code` removed by hand from the callback URL;
- callback URL reloaded after the login completed, or opened again in a new tab;
- `redirect_uri` edited by hand in the authorization request, with the default and with the lax client;
- `response_type` or `scope` edited by hand in the authorization request;
- two logins in two tabs, interleaved by hand; a login abandoned and restarted;
- `CLIENT_AUTH=post`;
- the callback of one login pasted into the tab of another.

## Evaluation
```
python3 evaluate.py round-2
```
Writes `round-2/results.md`, `round-2/results.json` and `round-2/checker-report.json`.
