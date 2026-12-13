# Item 4, scope check (R8): Ory Oathkeeper CVE-2021-32701 (GHSA-vfvf-6gx5-mqv6, GHSA-qvp4-rpmr-xwrr), v0.38.11-beta.1 vs v0.38.12-beta.1

Flaw (as described in `_rs-work/token33/ANALYSIS.md` and reproduced here; the GitHub advisory API was rate-limited on
2026-12-13, so the advisory text was not re-read in this item): with the introspection cache enabled, a token that
was valid for a rule requiring scope `foo` is served from the cache for a rule requiring scope `bar`.

Why a new requirement: R1-R7 hold in the attack (audience, issuer, validity, signature are those of a regular token);
only the scope separates it.

## Requirement added (shipped model `reference-token-presentation.json`)
R8, type `presented` with `coversFrom: requiredScopes`: the `scope` claim of the presented token, read as a
space-delimited list, contains every scope that the deployment requires for the request path
(`presentation.requiredScopes`: path, exact or prefix with `*`, optionally with the method, to scopes). R8 is in the
list of R6: a presentation that violates it must not be served.
- RFC 6749, Section 7 (https://www.rfc-editor.org/rfc/rfc6749.txt): "The resource server MUST validate the access
  token and ensure that it has not expired and that its scope covers the requested resource."
- RFC 6750, Section 3.1 (https://www.rfc-editor.org/rfc/rfc6750.txt): "insufficient_scope: The request requires
  higher privileges than provided by the access token. The resource server SHOULD respond with the HTTP 403
  (Forbidden) status code".
- Where the scope of the token is read: RFC 9068, Section 2.2.3 (https://www.rfc-editor.org/rfc/rfc9068.txt): "If an
  authorization request includes a scope parameter, the corresponding issued JWT access token SHOULD include a
  "scope" claim as defined in Section 4.2 of [RFC8693]."; RFC 8693, Section 4.2: "The value of the "scope" claim is a
  JSON string containing a space-separated list of scopes associated with the token".
- Optional part: the claim is a SHOULD, so a token without it, an opaque token, a path with no entry and an empty
  `requiredScopes` (the shipped default) are not evaluable, never violated.

## Setup (2026-12-13)
`run_one.py` (setup of `_rs-work/go2/oathkeeper-cve-2021-32701/case.py`): Oathkeeper decisions API, rules `/foo`
(required scope `foo`) and `/bar` (`bar`), `oauth2_introspection` with cache enabled and `scope_strategy: exact`,
introspection at our own Keycloak (realm `msc-rs-backlog`, client `oath-rs`, client scopes `foo` and `bar`). A new
Oathkeeper container and a new Logger per run; Oathkeeper on 11382, Logger listener 11390. `model.json` = the shipped
model with `to: RS`, R1 = `oathkeeper`, R2 = the issuer, `requiredScopes` = `/decisions/foo: foo`, `/decisions/bar: bar`.
The token has two audiences because Oathkeeper fails (500) on an introspection answer whose `aud` is a string.
- conforming: token with scope `foo bar`; GET /decisions/foo, GET /decisions/bar.
- attack: token with scope `foo`; GET /decisions/foo (cached), GET /decisions/bar.

## Verdicts (raw `runs/*/checker-report.json`, `verdicts.txt`)

| cell | /decisions/bar | codes | R8 | R6 |
|---|---|---|---|---|
| affected, conforming (5) | 200 | none 5/5 | pass | pass |
| affected, attack (5) | **200** | `constraint:R8`, `constraint:R6` 5/5 | fail | **fail** |
| fixed, conforming (5) | 200 | none 5/5 | pass | pass |
| fixed, attack (5) | 403 | `constraint:R8` 5/5 | fail | pass |

**Detected by R6 through R8**: R6 is violated in 5/5 attack runs on the affected release and in 0/5 on the fixed one;
the 10 conforming runs violate nothing. R8 alone is a requirement on the presentation (the attacker's request is the
same on both releases), as R1 is; the resource server's behaviour is separated by R6. R1, R2, R3, R5 pass in all 20.

## Not covered by R8 as it is (not run)
- Opaque tokens (Gitea CVE-2026-28699, CVE-2026-58444; Cloudreve CVE-2026-54560): the scope is not in the token; it
  would have to be taken from the token response or the introspection answer of the capture. Not evaluable today.
- A `scopes` array claim instead of `scope` (Pixelfed CVE-2024-25108, Laravel Passport): the claim is not read.
These cases were not built; they are reported as open, not as detected.
