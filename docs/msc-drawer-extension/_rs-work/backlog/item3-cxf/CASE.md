# Item 3 (I2b, I3b): Apache CXF CVE-2019-12419 (GHSA-cw6w-q88j-6mqf), 3.2.10 vs 3.2.11

Earlier result (`_rs-work/idp-bind1/case2-cxf-clientbind/CASE.md`): miss. The attacker (client B) authenticates with
its own HTTP Basic credentials and redeems the code of client A naming A in the body (`client_id=msc-a`); the Logger
recorded only the body's `client_id`, so I2 held.

## Changes
- Logger (`Pipeline.addAuthenticatedClient`): a request with `grant_type` gets the field `authenticated_client` =
  the user name of the HTTP Basic credentials, else the `client_id` sent with a `client_secret`, else the `sub` of a
  `client_assertion`; absent if the request authenticates no client. The secret is never recorded. The field is
  recorded only if the configuration lists `authenticated_client` in `metadata` (existing captures are unchanged).
- Model `reference-oidc-idp-code.json`: I2b `T4.authenticated_client = T1.client_id` (`optional`: not evaluable when
  the field is absent, i.e. public client or a capture without the field), I3b no T5 when I2b is violated.
- Checker: `optionalRepeats` (a repeated occurrence without the optional field is not evaluated).

## Clauses (https://www.rfc-editor.org/rfc/rfc6749.txt, https://www.rfc-editor.org/rfc/rfc7523.txt)
- RFC 6749, Section 4.1.3: the authorization server MUST "ensure that the authorization code was issued to the
  authenticated confidential client, or if the client is public, ensure that the code was issued to "client_id" in
  the request".
- RFC 6749, Section 10.5: "If the client can be authenticated, the authorization servers MUST authenticate the client
  and ensure that the authorization code was issued to the same client."
- Who the authenticated client is: RFC 6749, Section 2.3.1 (HTTP Basic, or `client_id` and `client_secret` in the
  body); RFC 7523, Section 3: "For client authentication, the subject MUST be the "client_id" of the OAuth client."

## Setup (2026-12-13)
`AsMain.java` and `http_min.py` are the files of the earlier case (CXF's own `AuthorizationCodeGrantService` and
`AccessTokenService` on Jetty, in-memory provider, a filter that validates HTTP Basic and sets the principal).
CXF 3.2.10 and 3.2.11 from Maven Central, Java 17. `run_case.py`: AS on 11370, Logger listeners 11372/11371,
one Logger per run. `model.json` = the shipped model with the redirect URI in C1/I1.
- conforming: A redeems its own code (Basic A, `client_id=A`).
- attack (the advisory's): B redeems A's code (Basic B, `client_id=A` in the body).

## Verdicts (raw `runs/*/checker-report.json`, `verdicts.txt`)

| cell | token endpoint | codes | I2 | I2b | I3b |
|---|---|---|---|---|---|
| 3.2.10 conforming (5) | 200 | none 5/5 | pass | pass | pass |
| 3.2.10 attack (5) | 200, token issued | `constraint:I2b`, `constraint:I3b` 5/5 | pass | fail | **fail** |
| 3.2.11 conforming (5) | 200 | none 5/5 | pass | pass | pass |
| 3.2.11 attack (5) | 401 `invalid_client` | `constraint:I2b`, `missing:T5`, `unexpected:Error` 5/5 | pass | fail | pass |

**Detected by I3b**: violated in 5/5 attack runs on the affected release and in 0/5 on the fixed one; the 10
conforming runs violate nothing. I2b is violated in the attack runs of both releases: it is a requirement on the
request (the attacker's request is the same on both), exactly as I2 with I3; the authorization server's behaviour is
separated by I3b.

## Limits of what was run
- The principal is set by our filter, not by a real container; the branch without a principal was not tested (as in
  the earlier case).
- `client_secret` in the body and `client_assertion` as sources of `authenticated_client` are covered by unit tests
  only; the signature of the assertion is not verified by the Logger (the `sub` is what the request claims).
- The captures hold no secret, credential or code in clear (asserted by the driver at every run).
