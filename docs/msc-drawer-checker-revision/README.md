# Revision of MSC Checker after the evaluations with legitimate variants and unmodified Clients

The evaluations in `../msc-drawer-variants` and `../msc-drawer-conformance-apps` were run with MSC Checker frozen.
They showed three false alarms on legitimate variants of the login and one deviation that was not reported.
This directory records the changes made afterwards and the outcomes predicted for them. This file was committed
together with the changes and before any evaluation was run again.

## Changes

1. **Abandoned attempt (MSC Checker).** A session in which only the first transition of the model was observed,
   and which is followed in the capture by another session, is an attempt that the user abandoned: its missing
   transitions are not reported. The JSON report lists such sessions in `abandoned`. A capture with a single
   session, or a session with any other deviation, is checked as before.
2. **Consent screen (configuration of Phases 1 and 2, not MSC Checker).** The Endpoint List of
   `../msc-drawer-variants/config/oidc-keycloak-variants.json` listed the login form of Keycloak but not its
   `required-action` and `consent` pages; the redirection with the code issued after the consent was therefore
   unclassified. The two endpoints, and the label of the authorization response issued by the second, are added.
3. **Refresh token grant (reference model and MSC Checker).** The model can declare messages that are allowed
   after a given transition and are not part of the login (`auxiliaryAfter`). The OIDC model declares a token
   request with `grant_type=refresh_token` carrying a `refresh_token` after T5 (RFC 6749, Section 6). Such a
   request, and the response to it, are accepted only once T5 has been observed.
4. **Equality constraints when the compared field is absent (MSC Checker).** An `equal` constraint was not
   evaluable when the field on its right-hand side was missing. It now fails when the field on its left-hand
   side is present: for example, a callback that carries a `state` although the authorization request carried
   none violates C3, and a token request in that run violates C7. It stays not evaluable when both are missing.

## Predictions

- P1. `abandoned-login`, `consent`, `refresh`: no alert in 5 of 5 new runs each.
- P2. The other nine variants: same reported deviations as before in every run.
- P3. `passport-oauth2`, callback with an added `state` (recorded runs): C3 and C7 are reported in 5 of 5 runs.
  With the `state` removed, the report does not change: the authorization request carries no `state`, so the
  callback equals that of the conforming login, and only the missing `state` is reported. Hypothesis H2 of that
  evaluation then holds in 135 of 140 runs.
- P4. Mutated recorded runs: the runs of the operator `drop-T1-state` additionally report C2, C3, and C7 in 10 of
  10 runs (the recorded authorization response, callback, and token request still carry the `state`). Its
  expected set, fixed before as `field:T1.state`, is extended accordingly. No other operator changes.
- P5. Every other evaluation in the repository reports the same deviations as before when run again on its
  recorded event logs.

A prediction that fails is reported as such.

## Comparison of the two versions on the recorded event logs, and amendment

Before the evaluations were run again, the checker before the revision and the revised one were applied to the
1,136 event logs in the repository under each of its 17 reference models, and the reported deviations compared.
Two differences were not predicted:

- **Amendment to change 4.** In 21 logs (callback without a code, after which the Client sends a token request
  with an empty `code` parameter), C5 was additionally reported, against P5. An empty value is now treated as an
  absent field in the new rule: it fails only when the left-hand field has a non-empty value. With this
  amendment the 21 logs report the same deviations as before.
- **Two manual traces (P5 fails).** In `../msc-drawer-holdout`, traces `r2-17` and `r3-20` contain an abandoned
  attempt followed by a complete login. Their annotation, written before the check of their round, expected the
  missing transitions of the abandoned attempt to be reported, and the checker frozen for the round reported
  them. With change 1 they are no longer reported. The results of the rounds are those of the frozen checkers
  and are not recomputed; the revised checker disagrees with these two annotations.

The other differences are those predicted in P1 (recorded runs of `abandoned-login` and `refresh`), P3, and P4.

The expected sets of the mutation operators (`../msc-drawer-conformance-keycloak/evaluation/expected.json`) were
in the end left as fixed originally, against what P4 announced: the additional deviations of `drop-T1-state` are
listed as additional in `results.md`.

## Results

| Prediction | Outcome |
|---|---|
| P1 | Holds: `abandoned-login`, `consent`, and `refresh` raise no alert in 5 of 5 new live runs each (`../msc-drawer-variants/evaluation/variants-results.md`; with the checker frozen: `variants-results-frozen.md`) |
| P2 | Holds: the other nine variants report the same deviations in 45 of 45 new live runs |
| P3 | Holds: C3 and C7 in 5 of 5 runs of `passport-oauth2` with an added `state`; no change with the `state` removed; H2 in 135 of 140 runs (`../msc-drawer-conformance-apps/evaluation/apps-results.md`; frozen: `apps-results-frozen.md`) |
| P4 | Holds: C2, C3, and C7 additionally reported in the 10 runs of `drop-T1-state`; the 318 expected deviations are all still reported, 129 of them on the browser traffic |
| P5 | Fails in two manual traces (above). It also fails in one case of `adversarial_sessions.py` (callback without `state` and `code`, while the recorded token request keeps its code): four of its five constructed captures additionally report C5, as change 4 implies. All other reports are unchanged |

The unit tests of MSC Checker (`frontend/msc-logger-2/test`) cover each change and the cases that must still be
reported: a single incomplete session, a refresh request in place of the token request, a run without any `state`.

## Chronology and reproduction

- The changes and the predictions are in one commit (`6aaf55d`); the amendment is in `7f64c36`; the 60 live runs
  of the variants were made after both. The outcomes on recorded logs (P3, P4, and P1 for `abandoned-login` and
  `refresh` on the logs of the first evaluation) follow deterministically from the changes: for them, the
  predictions document what we expected, and the repository cannot show that they were not computed first.
- `compare_versions.py` repeats the comparison of two builds. Of the 1,136 event logs, 796 are tracked and 340
  are derived (`../msc-drawer-conformance-keycloak/evaluation/traces`, regenerated by `mutate.py`). The logs of the
  variants compared at the time were those of the first evaluation (commit `ebf2cf1`); `runs/` now holds the new
  ones, on which the comparison gives the same four groups of differences.
- With the checker frozen, the results on the mutated runs are in
  `../msc-drawer-conformance-keycloak/evaluation/results-frozen.md` (no additional deviation in the 270 runs);
  `results.md` is that of the revised checker (C2, C3, C7 additional in the ten runs of `drop-T1-state`).

## Guards added after an adversarial review of the revision

A review of the revised checker with constructed event logs found two cases in which a change hid a deviation.
Both were closed (unit tests in `frontend/msc-logger-2/test`), and all the results above were recomputed with the
final checker, with no difference.

- **Follow-up (change 3).** The refresh request was accepted on its label and `grant_type` alone. It is now
  accepted only if it has the sender and the receiver of the token request, carries `refresh_token` and
  `Authorization` in the declared locations, and carries no `code`; its response is accepted only if it is a token
  response with the values required of T5 for caching and token type. Otherwise the message is checked as any
  other event and reported.
- **Abandoned attempt (change 1).** Without the redirection of the Client in the capture, a second authorization
  request with another `state` may be the first one edited in the browser. The rule now applies only if the
  redirections of the Client that issue the `state` of the abandoned session and of the next one are in the
  capture.

Known limits of the revised checker: an attempt abandoned after a complete login (the last session of the
capture) is still reported as incomplete; a refresh request sent while another login is open is matched as the
token request of that login; a callback with an empty `state` when the authorization request carried none is not
reported as C3 (a consequence of the amendment); `auxiliaryAfter` is declared in the OIDC model and its
browser-only restriction only.
