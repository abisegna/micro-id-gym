# MIG-T passive tests as an offline baseline

This folder runs the passive tests of the MIG Testing Tool (MIG-T, Burp extension, `tools/mig-t`, commit
`ad54708`, jar `mig-t-beta-jar-with-dependencies.jar`, unmodified) offline on the recorded traces, with a MIG-L suite
that encodes the reference model `frontend/msc-logger-2/config/reference-oidc-code-confidential.json`.

| File | Role |
|---|---|
| `MigtOffline.java` | Harness: loads `msg_def.json`, a suite, and one or more messages files; runs every passive test with MIG-T's own `Test.execute`; prints `{test: pass \| fail \| not applicable}` |
| `migt.sh` | Builds the harness against the MIG-T jar (`./migt.sh build`) and runs it |
| `events_to_http.py` | Converts one `events.jsonl` into a messages file (raw HTTP request/response pairs) |
| `make_suite.py` | Generates `msg_def.json` and `oidc-profile-suite.json` from the reference model |
| `msg_def.json` | MIG-T message types for T1-T5 |
| `oidc-profile-suite.json` | MIG-L suite: 40 passive tests, each named after the MSC Checker deviation code it encodes |
| `score.py` | Converts and runs a list of traces, maps failed tests to deviation codes, scores like `channels_baseline.py` |

## How to run

From `docs/msc-drawer-conformance-keycloak`:

```sh
evaluation/mig-t/migt.sh build                                   # once (JDK: $(/usr/libexec/java_home))
python3 evaluation/mig-t/events_to_http.py runs/base-01/events.jsonl /tmp/base-01.json
evaluation/mig-t/migt.sh evaluation/mig-t/msg_def.json evaluation/mig-t/oidc-profile-suite.json /tmp/base-01.json
python3 evaluation/mig-t/score.py runs/base-*/events.jsonl                                   # set-up check
python3 evaluation/mig-t/score.py --list evaluation/expected.json --out evaluation/mig-t/migt-baseline   # all 316 traces
```

`MIGT_LOG=<file>` keeps MIG-T's console output (warnings, stack traces of exceptions it catches); it is
discarded otherwise. `MIGT_JAR` and `JAVA_HOME` override the defaults.

## How MIG-T runs offline

In Burp, the GUI parses the suite (`Main.readJSONinput`: `{"test suite": {...}, "tests": [{"test": {...}}]}`),
records the messages of the test's session, and calls `res = test.execute(session.messages, messageTypes)`
(`ExecutePassives`); a `ParsingException` makes the test not applicable, and the result shown is "passed"/"failed"
if `test.applicable`, else "not applicable" (`Main.update_gui_test_results`). `MigtOffline` does exactly this, with
the messages built from raw bytes instead of Burp's proxy history. Since `HTTPReqRes(byte[], byte[])` does not parse
the messages (the Burp constructor does it with Burp's helpers), the harness sets what the helpers would: header lines
including the request/status line, body offsets, request URL, host, port, protocol. An exchange without a response
gets `isResponse = false` and one without a request `isRequest = false`. The suite and the message types are parsed
again for every test and every trace, because MIG-T objects keep state across executions (variables, results, and
the operand of a `use variable` check, see below). The class is in package `migt` only to read the package-private
`Test.applicable`; no MIG-T source is changed.

Semantics of a passive test (`Test.execute`, confirmed in the code and on an empty message list): messages are
visited in order; for each, every operation whose message type matches it is executed; the test fails at the first
operation whose checks fail. An operation whose message type matches no message stays `applicable = false`, and the
whole test is then **not applicable**, not failed. Hence a passive test cannot report a missing message, and
`score.py` maps only "fail" to a deviation.

## Reconstruction of the HTTP messages (`events_to_http.py`)

Nothing depends on `expected.json`; the converter reads only the trace and the run configuration, and does not use
the event labels or the `anomalous` flag.

1. Hosts: party -> host from the `endpoints` of the trace's `config.json` if present, else of
   `config/oidc-keycloak.json` (AS `localhost:8080`, Client `localhost:5050`); scheme http. None of the 316 traces
   has its own `config.json`.
2. Pairing: in capture order, a response closes the oldest open request sent in the opposite direction (request
   src = response dst and vice versa). A response with no such request (only in reordered or inserted traces) is an
   exchange without request; an unanswered request is an exchange without response. Exchanges are ordered by their
   first event, as in Burp's proxy history.
3. Request: `METHOD /path?query HTTP/1.1` with the recorded `query` parameters in recorded order,
   percent-encoded (space as `%20`); `Host`; recorded `header` parameters; recorded `body` parameters as an
   `application/x-www-form-urlencoded` body with `Content-Type` and `Content-Length`.
4. Response: `HTTP/1.1 STATUS Reason`; for `STATUS -> URL`, `Location: URL?<location query parameters>`; recorded
   `header` parameters; recorded `json body` parameters as a JSON object of strings (as recorded, e.g. `expires_in`
   `"300"`) with `Content-Type: application/json`; `Content-Length`.
5. Values (including the tags that replace secrets, e.g. `Basic ...`) are copied as recorded. Anything the logger did
   not record (cookies, login form fields, other headers, HTML bodies) is not reconstructed; MSC Checker does not
   see it either. Parameters with location `id token` (claims decoded by the logger) are not emitted; they do not
   occur in the 316 traces.

## Message types (`msg_def.json`)

Each transition is identified by the content of its own message, following the rule MSC Logger uses to label the
event (`config/oidc-keycloak.json`, `labels`), so that a requirement outside the identification can fail:

| Type | Identified by |
|---|---|
| T1 AuthRequest (request) | path `.../openid-connect/auth`; `response_type`, `client_id`, `redirect_uri` in the query |
| T2 AuthResponse (response) | `Location` header with a `code` query parameter |
| T3 Callback (request) | path `/cb`; `code` in the query |
| T4 TokenRequest (request) | `POST .../openid-connect/token`; `grant_type` in the body |
| T5 TokenResponse (response) | `access_token` in the JSON body |

Differences from the logger: T2 and T5 are identified without the path of the request they answer (MIG-T checks a
response type on the response only); T4 is identified without `code`, because "code present in any location" is not
expressible (see below). A field that is part of the identification cannot be reported missing: a message without
it is not identified, and its tests are not applicable (the logger would not label it either, and MSC Checker would
report the message as missing).

## What the suite encodes

One test per deviation code of MSC Checker; a failed test reports its name. Regular expressions are used
(`check regex`) because MIG-L's `check param` is not usable here: over `url` its value pattern
`(?<=[?&]name=)[^\r\n&]*` runs to the end of the request line, so the value of the last query parameter includes
`" HTTP/1.1"` (a MIG-T bug, present online too), and over `body` it is refused. MIG-T URL-decodes the section before
matching.

| Requirement | Code(s) | In MIG-L | How |
|---|---|---|---|
| T1 required fields | field:T1.{response_type, client_id, redirect_uri, scope, state, nonce} | yes (scope, state, nonce); identification for the other three | `in url`, `check regex [?&]f=`, `is present: true` |
| T1 value | value:T1.response_type | yes | "if present, equals": regex matching a value other than `code`, `is present: false` |
| T1 locations | location:T1.{response_type, client_id, redirect_uri, state} | yes | the field is absent from every other location (header, form body, JSON body): one `is present: false` check per location |
| T2 required fields | field:T2.{code, state} | yes (state); code is identification | `in head`, `^Location: ...[?&]f=` |
| T2 locations | location:T2.{code, state} | yes | absent as header, in form or JSON body |
| T3 required fields | field:T3.{code, state} | yes (state); code is identification | `in url` (model gives no location; RFC 6749 4.1.2: query) |
| T4 required fields | field:T4.{grant_type, code, redirect_uri, Authorization} | yes (code, redirect_uri, Authorization); grant_type is identification | `in body` / `in head ^Authorization:` (redirect_uri: body, RFC 6749 4.1.3) |
| T4 value | value:T4.grant_type | yes | as T1 |
| T4 locations | location:T4.{grant_type, code, Authorization} | yes | absent from the other locations |
| T5 required fields | field:T5.{access_token, token_type, id_token, Cache-Control, Pragma} | yes; access_token is identification | JSON body (token_type, id_token: RFC 6749 5.1) or header |
| T5 values | value:T5.{token_type, Cache-Control, Pragma} | yes | as T1; token_type case-insensitive (`(?i:...)`), as in the model |
| T5 location | location:T5.access_token | yes | absent as header (always passes when T5 is identified, since identification requires it in the JSON body) |
| C1 redirect_uri registered | constraint:C1 | yes | value of T1.redirect_uri, `is in: [registered URIs]` |
| C2 T2.state = T1.state | constraint:C2 | yes | operation on T1 saves `state` (`from url`, `save`), operation on T2 checks the Location value with `is: T1_state`, `use variable: true` |
| C3 T3.state = T1.state | constraint:C3 | yes | as C2 |
| C4 T3.code = T2.code | constraint:C4 | yes | T2 saves the code from Location (`from head`, `save match`); T3 checks it |
| C5 T4.code = T3.code | constraint:C5 | yes | T3 saves `code` from the URL; T4 checks the body value |
| C6 T4.redirect_uri = T1.redirect_uri | constraint:C6 | yes | T1 saves `redirect_uri`; T4 checks the body value |
| C7 no T4 if C3 is violated | constraint:C7 | **no** | see below |
| Each of T1-T5 occurs | missing:Tn | **no** | an operation with no matching message makes the test not applicable, never failed |
| Order T1<T2<T3<T4<T5 | order:Ti<Tj | **no** | MIG-L has no order assertion; a variable used before it is saved raises a ParsingException, i.e. not applicable |
| No other message (duplicates, errors, unlabelled) | unexpected:* | **no** | MIG-L cannot count matches or assert that no message of a type exists; a test on an "error" type with an always-failing check would approximate it, and is not included |
| Well-formed message (anomalous) | malformed:Tn, unexpected:anomalous | **no** | not a requirement MIG-L can state beyond the checks above |
| Sender and receiver of each message | (part of missing/unexpected in MSC Checker) | **no** | MIG-T sees the Host of a request, not who sent it; message types are not bound to parties |

40 tests: 19 field, 5 value, 10 location, 6 constraint (C1-C6). Of the 12 requirements of the model (T1-T5 as
messages with their fields, values and locations, and C1-C7), field/value/location checks of T1-T5 and C1-C6 are
expressible; C7, and the presence, order, uniqueness and sender of the messages, are not.

Why C7 is not expressible: it asks for a failure when two things hold together (C3 is violated and a T4 exists). A
passive test fails when any of its matched operations fails, i.e. its failure is a disjunction of per-message check
failures, and an operation that matches nothing makes the test not applicable; the conjunction "T3.state differs
from T1.state, and some T4 exists" cannot be built from these (the state is not in T4, so no variable links them).

## Known limitations and MIG-T behaviour (not worked around)

- **Field tests look in one section.** MIG-L has no disjunction across message sections (`url`/`head`/`body`), so
  "field present in any location" is not expressible. A field test looks in the section of its model location (or
  of its standard location when the model gives none). A field found in another section fails both its location
  test and its field test, while MSC Checker reports only `location:`.
- **Equality tests are not conditional.** `is` with `use variable` compares with the empty string when the field is
  absent, so C2-C6 also fail when a compared field is missing (MSC Checker reports only the missing field). C5 and C6
  read T4's values from the body, so they also fail when the code or redirect_uri is moved out of the body. Value
  tests, instead, are written as "present with another value" and do not fire on absence.
- **`use variable` works once per test (MIG-T bug).** `Check.execute_http` overwrites the check's operand (the
  variable name) with the variable's value; when the operation matches a second message, MIG-T looks up a variable
  named after that value, raises a ParsingException, and the test becomes not applicable. This affects traces with
  two messages of the same type (duplicated callback or token request, two logins); it cannot cause a failure.
- **Message order.** A save operation must match before the check that uses the variable; when the checked message
  comes first, the test is not applicable.
- **Channels.** The suite is run on the whole trace, back channel included. MIG-T in Burp sees the back channel
  (T4, T5) only if the Client is configured to use Burp as its HTTP proxy, as the Client of these runs used the
  logger's proxy; with a browser-only capture, only the T1-T3 and C1-C4 tests can run.
- **URL decoding.** MIG-T URL-decodes the whole section before matching, so a value containing an encoded `&` or
  space would be cut; this does not occur in the traces.

## Set-up check

On the 10 conforming base runs (`runs/base-01` ... `runs/base-10`), all 40 tests pass (400 of 400), with no MIG-T
warning or exception in the log. As a control that the tests are not vacuous, a copy of the suite with each test
altered to its negation on conforming data (field name changed, expected value changed, location check moved to the
field's own location, C1 set changed, C2-C6 compared with another field) fails all 40 tests on the same 10 runs.
No mutated, live-scenario or limit-case trace has been run.

## Predictions, fixed before the run on the 316 traces

MIG-T is the commit ad54708 of the Testing Tool (2025-01-23), unmodified. The only traces run before these
predictions were committed are the 10 conforming runs `runs/base-01..10` (set-up check above). Of the 318
expected deviations of `evaluation/expected.json` (the 10 coverage controls inside the ID Token excluded), 165 have
a code that the suite encodes; the other 153 are missing transitions (59), order (40), C7 (11), duplicated, extra
error or anomalous messages (42), and one malformed T4, which a passive MIG-L test cannot express.

- **M1.** No expected deviation among the 153 that the suite does not encode is reported (by construction).
- **M2.** Of the 165 that it encodes, MIG-T reports at least 150. The misses occur only where a test becomes "not
  applicable": the message is not recognised, the checked message precedes the one that saves the variable, or a
  variable is used a second time.
- **M3.** In the traces without expected deviations, MIG-T fails no test only on the 10 conforming runs; on the others
  (legitimate variants and limit cases), any failed test is reported as an alert.
- **M4.** Codes reported but not expected arise only from the behaviours documented above: a moved field also fails
  its `field:` test, equality tests fail when a compared field is absent, and C5 and C6 read T4 from the body.

The run is: `python3 evaluation/mig-t/score.py --list evaluation/expected.json --out evaluation/mig-t/migt-baseline`.

## Results (run after the predictions were committed)

`migt-baseline.md` and `migt-baseline.json`. The suite reported 165 of the 318 expected deviations: all 165 that it
encodes and none of the other 153 (M1 and M2 hold). Of the 129 expected deviations visible in the browser traffic
only, it reported 64; of the 128 visible in the server-to-server messages only, 61; of the 61 relating both
channels, 40 (C5 and C6, not C7 or the order of T3 and T4). It raised no alert on the 31 traces without expected
deviations (M3). The codes reported but not expected are C2 and C3 in the 10 traces of drop-T1-state (equality
tests on an absent field) and C5 and field:T4.code in the 10 traces of move-T4-code-query (T4 read from the body),
as M4 predicted; these 20 traces are thus reported with more codes than MSC Checker reports.
