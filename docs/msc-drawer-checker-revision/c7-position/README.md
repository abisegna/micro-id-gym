# MSC Checker 7: position of the token request in the report of C7

The report of a constraint of type `absentIfViolated` (C7) now states where the forbidden transition was observed:
`observed T4 (event 8), after T3 (event 7) in the same session`, or `observed T4 (event 7), before T3 (event 9): the
trace does not show that the party continued after T3`. The codes of the deviations do not change.

- `regress.py <old.jar> <new.jar> <model>`: runs both versions on every event log under `docs/` and compares the
  codes. Result: 1,667 event logs, identical codes in all; 148 items of this type, all with the token request after
  the callback.
- `token-request-before-callback.jsonl`: the CSRF run of `../../msc-drawer-conformance-keycloak/runs/fig-csrf` with
  the token request and its response moved before the callback, a constructed log for the second wording.
