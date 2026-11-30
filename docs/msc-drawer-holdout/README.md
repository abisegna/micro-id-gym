# Holdout: manual traces annotated before the check

Traces recorded by hand in a browser, on the Keycloak 26 deployment of `../msc-drawer-conformance-keycloak`, and
checked once with the checker and reference model frozen at commit a62743d (`checker/`, hashes in
`checker/SHA256SUMS`). None of these traces was used to develop or tune the logger, the labeling rules, the model
or the checker, and none comes from the scripted driver or the mutation operators.

## Rules
1. The checker and the model are frozen: `evaluate.py` refuses to run if their hashes change. No change to the
   logger, the configuration, the model or the checker is made between the first capture and the evaluation.
2. Each trace is annotated in `annotations.csv` right after its capture, from what was done in the browser and from
   the definitions of the model (Table 8 of the paper), without running the checker or opening the trace in the web app.
3. `evaluate.py` runs once, after all traces are annotated. It records the SHA-256 of `annotations.csv`. An
   annotation is not changed after the evaluation; disagreements are analyzed and reported as they are.
4. Every trace recorded is evaluated: no trace is discarded after the check.

## Recording a trace
```
cd ../msc-drawer-conformance-keycloak && docker compose up -d && cd -
./capture.sh h01                          # Client with default settings
./capture.sh h02 "CHECK_STATE=0"          # Client that does not check the state
```
A clean Chrome profile opens with all traffic sent through the logger. Start the login at
`http://localhost:5050/login`, use the test user in `../msc-drawer-conformance-keycloak/.env`, do the actions of the
trace, then press Enter in the terminal.

## Annotation (one row per trace)
`id,client_settings,actions,expected_findings,annotated_at`

`expected_findings`: the codes that a correct check must report, separated by `;`, or `none`:

| Code | Meaning |
|---|---|
| `constraint:C1` … `constraint:C7` | constraint violated (Table 8) |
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
python3 evaluate.py
```
Writes `results.md`, `results.json` and `checker-report.json`.
