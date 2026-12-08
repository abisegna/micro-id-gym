# Profile to annotate against

The logins in `runs/` follow (or fail to follow) the OpenID Connect Authorization Code Flow with a confidential
Client. Parties: the **User-Agent** (a browser played by a script), the **Client** (a web application on
`localhost:5050`) and the **AS** (the Identity Provider, Keycloak, reached at `localhost:8090`). The profile below is
the reference model of the paper (Table 1: five transitions, seven constraints C1-C7) with the basis of each
requirement (Supplement, Tables S4 and S5), plus the constraint C8 on the `nonce` of the ID Token (Supplement,
Section "Limit cases"). Use only this profile: not your own idea of OAuth/OIDC best practice.

Basis codes: **N** normative in RFC 6749 or OIDC Core; **P** choice of this profile, stricter than the standards;
**D** derived from a normative requirement or from another transition; **P+N** normative once the profile has chosen
to use the field; **P+D** derived from a normative requirement through a choice of the profile.

## 1. How to read a run

Each `runs/uNNN/` folder holds one login:

- `events.jsonl`: one JSON object per line, in capture order; **the position of a line (1, 2, ...) is the event
  number** to cite as evidence. Fields: `src`, `dst` (actors); `label` (kind of message, see below); `http` (method
  and path, or status and redirect target); `metadata` (protocol fields: `{"name": {"value": ..., "location": ...}}`);
  `anomalous` and `anomalies` (the logger's own filter on the message: endpoint, method, media type, required
  headers). Secret values are replaced by `redacted:<digest>`: equal digests mean equal values. The `Authorization`
  header is shown as `Basic ...`. `id_token.nonce` is the `nonce` claim decoded from the ID Token.
- `browser.log`: what the script playing the browser received at each step and the final outcome.
- `client-token.log`: one line per token request the Client sent, with the HTTP status it received; an empty file
  means the Client sent no token request.

Labels: `AuthRequest`, `AuthResponse`, `Callback`, `TokenRequest`, `TokenResponse` are the transitions T1-T5 when
they go between the actors below. `LoginInit`, `AuthRedirect`, `Request`, `Response` are auxiliary messages (login
start, the Client's redirect to the AS, the login form and its submission, other replies): they are allowed and are
never deviations by themselves. `Error` marks an error field or an HTTP error status.

Locations as written in the events: `query` (query string of the request), `location query` (query string of the
URL in the `Location` header of a redirect), `body` (form body), `json body`, `header`.

## 2. Transitions (all five must occur, in this order)

| Id | Label, src -> dst | Required fields (required value) [required location] | Basis |
|---|---|---|---|
| T1 | AuthRequest, User-Agent -> AS | `response_type` (`code`) [query], `client_id` [query], `redirect_uri` [query], `scope` (presence only; the value `openid` is not checked) | N: RFC 6749 s4.1.1; OIDC s3.1.2.1; P: query string, for the GET requests of the profile |
|  |  | `state` [query]; `nonce` (presence only) | P: `state` recommended (RFC 6749 s4.1.1, s10.12); `nonce` optional (OIDC s3.1.2.1), required by the profile |
| T2 | AuthResponse, AS -> User-Agent | `code` [location query] | N: RFC 6749 s4.1.2; P: default response mode (OIDC s3.1.2.5), other modes excluded |
|  |  | `state` [location query] | N: returned if sent in T1 (RFC 6749 s4.1.2); P: default response mode |
| T3 | Callback, User-Agent -> Client | `code`, `state` (no location requirement) | D: the redirection of T2, as observed at the Client |
| T4 | TokenRequest, Client -> AS | `grant_type` (`authorization_code`) [body], `code` [body], `redirect_uri` (presence only) | N: RFC 6749 s4.1.3, since T1 sends it; OIDC s3.1.3.1 |
|  |  | `Authorization` [header] (presence only: the `Basic` scheme and the success of the authentication are not checked) | N: client authentication of a confidential client (RFC 6749 s3.2.1), `client_secret_basic` by default (OIDC s9); P: the header, while RFC 6749 s2.3.1 also allows credentials in the body |
| T5 | TokenResponse, AS -> Client | `access_token` [json body]; `token_type` (`Bearer`, compared case-insensitively); `Cache-Control` (`no-store`); `Pragma` (`no-cache`) | N: RFC 6749 s5.1 (presence; `token_type` case-insensitive); N: OIDC s3.1.3.3 (`Bearer` unless another type was negotiated); P: no other type |
|  |  | `id_token` (presence) | N: OIDC s3.1.3.3 |

A location is checked only where the table gives one; a field without a required value is checked for presence only.
`iss` in the authorization response is not required. Fields not in the table (e.g. `session_state`, `iss`,
`expires_in`, `refresh_token`) are allowed. After T5, a further token request with `grant_type=refresh_token` (with
`refresh_token` and `Authorization`, without `code`) is allowed and is not a duplicate of T4.

## 3. Constraints

| Id | Constraint | Basis |
|---|---|---|
| C1 | T1.`redirect_uri` is in the list of redirection URIs registered for the Client. The list is exactly: `http://localhost:5050/cb` | N: OIDC s3.1.2.1 (exact match) |
| C2 | T2.`state` = T1.`state`: the AS returns the `state` it received | P+N: RFC 6749 s4.1.2 |
| C3 | T3.`state` = T1.`state`: the Client receives the `state` it sent | P+D: CSRF protection is mandatory, `state` only recommended (RFC 6749 s10.12) |
| C4 | T3.`code` = T2.`code` | D: T3 delivers T2 |
| C5 | T4.`code` = T3.`code` | D: the token request carries the code of the callback; RFC 6749 s4.1.3 requires the code issued by the AS |
| C6 | T4.`redirect_uri` = T1.`redirect_uri` | N: RFC 6749 s4.1.3 |
| C7 | T4 does not occur in a run in which C3 is violated (no token request after a callback with a mismatching `state`) | P+D: as C3 |
| C8 | T5.`id_token.nonce` = T1.`nonce`: the ID Token carries the `nonce` of the authorization request | N: OIDC Core s3.1.3.7 |

Compare redacted values by their digest. The profile does **not** say whether an equality constraint is violated when
one of its two values is missing (for instance, the field is absent, or the transition does not occur): decide by your
own reading, write your reason in `evidence`, and use `?` (below) if you cannot decide.

## 4. What counts as a deviation, and the codes to use

A deviation is a departure from sections 2-3 that the files of the run document. Write one row per deviation and run,
with exactly one of these codes (field names spelled as in the tables above, e.g. `field:T4.Authorization`):

| Code | Meaning |
|---|---|
| `missing:Tk` | the transition Tk does not occur in the login |
| `field:Tk.f` | Tk occurs without the required field f |
| `value:Tk.f` | the field f of Tk has a value other than the required one |
| `location:Tk.f` | the field f of Tk is at a location other than the required one |
| `malformed:Tk` | a message with the label of Tk is marked anomalous by the logger (`"anomalous": true`) |
| `constraint:Ck` | the constraint Ck is violated (in `evidence`, state the two values or the two events) |
| `order:Ta<Tb` | Tb occurs before Ta |
| `unexpected:duplicate:<label>` | a transition occurs more than once (a message with the label of a transition already seen), e.g. `unexpected:duplicate:Callback` |
| `unexpected:Error` | a message labeled `Error` occurs |
| `unexpected:anomalous` | a message marked anomalous that has the label of none of the transitions |
| `none` | the login conforms (no deviation) |

Rules:

1. Report each code at most once per run, even if it is documented by several events; cite one or more events.
2. Report every deviation you can document, including those that follow from another one (e.g. if T2 never occurs,
   T3-T5 may be missing too: list each that is missing).
3. `evidence`: the event number(s) in `events.jsonl` (e.g. `ev 7`, `ev 3 vs ev 7`) and/or the log line, with the
   values compared when relevant.
4. If you cannot decide whether a deviation is present, write the code followed by `?` (e.g. `constraint:C5?`) and
   say why in `evidence`. A `?` row counts as not listed.
5. If the run conforms, write one row with `none`.
6. Use only the files of the run and this profile. Do not run or read any conformance checker or tool output, do not
   look at the other annotator's sheet, and do not discuss runs with the other annotator before scoring.
