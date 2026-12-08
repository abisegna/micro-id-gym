# Instructions for the annotator

You check 84 candidate deviations in 24 recorded OpenID Connect logins (Authorization Code Flow, confidential
Client, Keycloak as the IdP, called AS in the logs). Work alone: do not talk about the task with the other
annotator until you have both sent your file, and do not open the micro-id-gym repository or the paper beyond the tables provided.

## What you receive

- `runs/rNN-events.jsonl`: the event log of one login. One JSON object per line, in order: sender (`src`), receiver
  (`dst`), the label of the protocol step (`label`, e.g. `AuthRequest`, `Callback`, `TokenRequest`), and the
  parameters with their location (`metadata`). Secret values (codes, tokens, client credentials) are replaced by
  tags: equal values have equal tags. For the ID Token, `id_token.nonce` is the `nonce` it carries.
- `model/table-1.pdf`, `model/tables-S4-S5.pdf`: the reference model (transitions T1-T5 and their fields, values,
  and locations; constraints C1-C7) and the basis of each requirement. `model/model.json` is the same model as a
  file, including C8: the ID Token carries the `nonce` of the authorization request.
- `labels.csv`: one row per candidate deviation, with the run it refers to.

The transitions are T1 authorization request, T2 authorization response, T3 callback (the authorization response as
received by the Client), T4 token request, T5 token response. Messages may have been changed in transit, so a run
may lack messages, repeat them, or contain error responses.

## What you do

For each row of `labels.csv`, open the event log of its run and fill the column `label` with one of:

- `correct`: the deviation is in the log and is the one described;
- `wrong`: it is not in the log, or it is described incorrectly;
- `undecided`: you cannot decide from the log and the model; write one line of reason in `reason`.

You may add a short reason for any label. Do not change the other columns. A candidate is judged on its own: other
deviations of the same run do not make it wrong. Send back `labels.csv` renamed `labels-H1.csv` (or `-H2`).

## The page `annotator.html`

Open `annotator.html` in a browser (double click; it needs no network). It holds the same files as the kit and
shows, for the candidate you select on the left:

- the candidate deviation, as in `labels.csv`;
- the requirement of the model that the candidate names: the transition with its required fields, values, and
  locations, or the constraint with the transitions it compares;
- the event log of the run as a table: number, time from the first event, sender and receiver, label, HTTP line,
  and each parameter with its value and location. `T1`-`T5` next to a label means that the label, sender, and
  receiver of the event are those of that transition in the model. Click a value to mark every event that carries
  the same value (for the constraints that compare two fields); click it again to clear. Error responses have a red
  background. The log as recorded is under "Event log as recorded (JSON)".

The page does not show the fields `anomalous` and `anomalies` of the events: they are diagnostics of the logger, not
messages, and you judge from the messages and the model. Do not use them in the `.jsonl` files either. The page
computes no label.

Choose `correct`, `wrong`, or `undecided` with the buttons or the keys `c`, `w`, `u`; move with `j` (next) and `k`
(previous). Write in the reason what you saw (event number, field, value). Your labels stay in the browser on this
computer; "Export CSV" writes `labels-H1.csv` (or `-H2`) with the columns of `labels.csv`, and "Import CSV" loads a
file exported earlier. Send back the exported file. You may also fill `labels.csv` by hand instead of using the page.
