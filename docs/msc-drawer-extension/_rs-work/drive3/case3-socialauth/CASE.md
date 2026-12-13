# Case 3 (drive3) — social-auth-core GHSA-vq6g-g6c7-5f2j / CVE-2026-57175
# SAML Response accepted without validating InResponseTo against the issued AuthnRequest

## Verdict: DETECTED. Separating requirement **S8** (no app access when InResponseTo does not bind the Response to the SP's AuthnRequest).

Affected **4.5.4** -> fixed **5.0.0** (`social-auth-core`, from the advisory's own patched-versions field
`< 5.0.0 -> 5.0.0`, read at `https://github.com/advisories/GHSA-vq6g-g6c7-5f2j`). Fix PR #1794, commit
`python-social-auth/social-core@5c72f711` (`social_core/backends/saml.py`: stores the AuthnRequest id in the
session and compares it to the Response InResponseTo in `auth_complete`, raising "SAML login failed: invalid
InResponseTo"). PINNED HEAD jar `6ae59d5a414ac834...` (HEAD 637b5188), re-verified before every batch and
recorded as `jar_sha` in every `runs/*/checker-report.json` (the working-tree jar had been modified by
another agent; it was not used). Shipped `config/reference-saml-sso.json`, deployment VALUES fitted only
(S1 = ACS `http://localhost:12660/complete/saml/`, S20 map `{http://localhost:12650/sso: urn:msc-rs-drive3:idp}`,
trustedSigners = SHA-256 of the throwaway IdP signing cert). No model / Logger / Checker / jar change.
Ports: proxy 12670, SP 12660, IdP 12650.

| release | scenario | runs | S2 | S3 | S8 | T4 served | outcome |
|---|---|---|---|---|---|---|---|
| 4.5.4 (affected) | conforming | 5 | 0 | 0 | 0 | rs-tester (200) | login OK |
| 4.5.4 (affected) | attack     | 5 | **5** | **5** | **5** | rs-tester (200, impersonation) | login OK despite bad InResponseTo |
| 5.0.0 (fixed)    | conforming | 5 | 0 | 0 | 0 | rs-tester (200) | login OK |
| 5.0.0 (fixed)    | attack     | 5 | **5** | **5** | 0 | — (ACS 500, no T4) | login refused ("invalid InResponseTo") |

**S8** (`absentIfViolated` T4 when S3 violated) fails 5/5 on the affected attack, 0/5 on the fixed attack,
0/10 conforming -> the detection. On the affected release the SP serves the account after a Response whose
InResponseTo does not match the issued AuthnRequest (T4/AppAccess present, event 9 after T3); on the fixed
release the ACS raises AuthFailed, no redirect to /app occurs, so T4 is absent and S8 passes. **S2**
(`T2.InResponseTo==T1.ID`) and **S3** (`T3.InResponseTo==T1.ID`) fail in BOTH attack cells — the mismatched
InResponseTo is the same crafted field in the IdP response regardless of the SP release — so they do not
separate the releases; reported separately per CRITERION-DECISION.md. The field-level note
`field:T2.ResponseSignature` appears in every cell (the IdP signs the Assertion, not the Response envelope),
including conforming, so it is a model observation outside the advisory's check, not a case failure. No
conforming run fails any constraint.

Raw evidence: `runs/<rel>-<scenario>-<n>/{checker-report.json,events.jsonl,config.json,browser.log}`;
aggregate in `runs/` (S2 5/5 both attack cells, S3 5/5 both attack cells, S8 5/5 affected-attack only).

## Advisory facts and the vector (** reconstruction from the upstream fix tests)

- Advisory: the SAML backend "accepted SAML responses on the Assertion Consumer Service endpoint" without
  binding them to a prior AuthnRequest; CWE-287. Affected `< 5.0.0`, fixed `5.0.0`.
- The affected `auth_complete` (4.5.4, `social_core/backends/saml.py` line 307) calls
  `auth.process_response()` with no `request_id`, so python3-saml never checks InResponseTo. The fixed
  `auth_complete` (5.0.0, lines 537-584) reads the stored AuthnRequest id
  (`_authn_request_id_session_key`) and calls `_validate_in_response_to`, which uses
  `constant_time_compare` and raises on mismatch/absence.
- Vector (** reconstruction, built from the fix PR's stored-request-id comparison): a full SP-initiated flow
  in which the IdP emits a SAML Response whose `InResponseTo` is a fresh value, not the AuthnRequest ID.
  The attack reaches the SP as a real SAML Response over HTTP POST to the ACS in the normal flow (verified:
  T3 ACS POST is recorded; the affected SP then serves /app, the fixed SP does not).

## Harness

`harness/` — SP (`settings.py`/`urls.py`/`app_views.py`/`manage.py`, Django 4.2 + social-auth-app-django 5.4.2
+ python3-saml 1.16, SAML backend, `wantAssertionsSigned`, `rejectUnsolicitedResponsesWithInResponseTo:false`);
IdP (`idp.py`, python3-saml `add_sign` RSA-SHA256, throwaway key, InResponseTo controlled by `m=conforming|attack`);
`Dockerfile` (lxml/xmlsec compiled from source to match libxml2). Driver `driver/saml_browser.py` (stdlib,
cookie-carrying, follows the ACS redirect to /app only when the SP accepts). Eval `eval.py`. Fitted model
`models/reference-saml-sso-fitted.json`. IdP/SP keys are throwaway build-time test material, never committed;
events.jsonl carry only the synthetic NameID `rs-tester` and the public test cert, no private key/cookie/absolute path.
Reproduce: build images `msc-rs-drive3-socialauth:{4.5.4,5.0.0}`, then `python3 eval.py`.
