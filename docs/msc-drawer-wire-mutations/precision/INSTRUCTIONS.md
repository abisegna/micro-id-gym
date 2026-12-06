# Annotation of login traces against a protocol profile

Each folder `rNNN` holds one login to a test deployment (a browser, a Client application on localhost:5050, an
Identity Provider called AS):

- `events.jsonl`: the messages captured by a passive logger, one JSON object per line, in order. `src` and `dst` are
  the actors, `label` the kind of message, `http` a summary of the HTTP message, `metadata` the protocol fields with
  their value and location, `anomalous`/`anomalies` the result of the logger's own filter on the message (endpoint,
  method, media type, required headers). Secrets are replaced by `redacted:<digest>`; equal digests mean equal values.
- `browser.log`: what the script that plays the browser received at each step, and the final outcome.
- `client-token.log`: one line for each token request that the Client sent, with the HTTP status it received
  (an empty file: no token request).

Some logins are regular; in others one message was changed, removed, added or repeated while the login ran. You are
not told which.

`model.json` is the profile: the transitions T1..T5 that a login must contain, in this order, each with its required
fields, required values and required locations, and the constraints C1..C8 across messages.

## Task

For each folder, list every deviation from the profile that you can document from these files, one per line, in
`annotations.csv` with the columns `run,code,evidence`:

| code | meaning |
|---|---|
| `missing:Tk` | the transition Tk does not occur in the login |
| `field:Tk.f` | Tk occurs without the required field f |
| `value:Tk.f` | the field f of Tk has a value other than the required one |
| `location:Tk.f` | the field f of Tk is at a location other than the required one |
| `malformed:Tk` | a message that is Tk is marked anomalous by the logger |
| `constraint:Ck` | the constraint Ck is violated (state the two values, or the two events) |
| `order:Ta<Tb` | Tb occurs before Ta |
| `unexpected:duplicate:<label>` | a transition occurs more than once (a message with the label of a transition already seen) |
| `unexpected:Error` | a message labeled Error occurs |
| `unexpected:anomalous` | a message marked anomalous that is none of the transitions |
| `none` | the login conforms |

`evidence` names the event (its position in `events.jsonl`) or the log line that documents the deviation. If you
cannot decide whether a deviation is present, write the code followed by `?` and say why. Do not use any file outside
this folder, and do not run or read any conformance checker: the point is your own reading of the traces.
