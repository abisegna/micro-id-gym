# Conformance check of MSC Logger 2 on SAML 2.0 (Keycloak 26)

Live runs of the SAML 2.0 Web Browser SSO profile, SP-initiated (AuthnRequest over HTTP-Redirect, Response over
HTTP-POST), with Keycloak 26 as Identity Provider and a minimal test Service Provider, captured with MSC Logger 2
(`../../frontend/msc-logger-2`) and checked against the reference model `reference-saml-sso.json`.

## Setup

Uses the Keycloak 26 of `../msc-drawer-conformance-keycloak` (realm `msc-study`, test user, and `.env` there):

```
(cd ../msc-drawer-conformance-keycloak && docker compose up -d)
python3 make_saml_clients.py           # registers msc-sp, msc-sp-lax, and msc-sp-unsigned in the realm
(cd ../../frontend/msc-logger-2 && ./build.sh)
python3 oracle_eval.py                 # 8 scenarios x 5 runs; writes oracle-results.md and oracle-report.json
```

- `sp/sp.py`: the test SP (standard library only). It does **not** verify XML signatures. Deliberately vulnerable
  variant: `CHECK_INRESPONSETO=0` (accepts a Response that does not answer its AuthnRequest).
- `saml_flow.py`: drives a login like a browser, including the auto-submitted form of the HTTP-POST binding;
  `--tamper-inresponseto`, `--tamper-relaystate`, and `--drop-param NAME` alter the posted form.
- `run_scenario.sh <name> "<SP env>" "<saml_flow.py options>"`: one scenario through the logger proxy; writes
  `runs/<name>/events.jsonl`. `config/saml-keycloak.json` is the Endpoint List.

## What the logger extracts

`SAMLRequest` and `SAMLResponse` values are decoded (Base64, and raw DEFLATE for the Redirect binding) and parsed
with DTDs disabled; the fields `ID`, `InResponseTo`, `Destination`, `AssertionConsumerServiceURL`, `Issuer`,
`StatusCode`, `Audience`, `Recipient`, `SubjectInResponseTo`, and the presence of `ResponseSignature`,
`AssertionSignature`, and of the Assertion become metadata of the event. The hidden fields of the HTTP-POST form are
extracted from the HTML response of the IdP. `SAMLResponse` is in the default list of redacted parameters: the raw
Response, which carries the Assertion, never reaches the outputs; its decoded fields do.

## Scenarios

| Run | SP / browser | Expected findings |
|---|---|---|
| `conforming` | defaults | none |
| `inresponseto-checked` | `--tamper-inresponseto` | C3; T4 missing; Error from the SP |
| `inresponseto-unchecked` | `CHECK_INRESPONSETO=0`, `--tamper-inresponseto` | C3, C8 |
| `relaystate` | `--tamper-relaystate` | C7 |
| `acs-strict` | `ACS_URL=http://attacker.localhost:6060/acs` | C1; T2–T4 missing; Error from the IdP |
| `acs-lax` | `SP_ENTITY_ID=msc-sp-lax`, same `ACS_URL` | C1; T3, T4 missing |
| `unsigned` | `SP_ENTITY_ID=msc-sp-unsigned` | T2 lacks `ResponseSignature` |
| `drop-samlresponse` | `--drop-param SAMLResponse` | T3 malformed; T4 missing; Error from the SP |

The SAML flow has no back channel: with the HTTP-POST binding, every message of the model crosses the browser.
Sessions are not correlated by a SAML field: each run contains one login, which MSC Checker assigns to the single
open session.

## Results

`oracle-results.md`: in all 40 runs, the findings of MSC Checker agree with the outcome classified without it (six
agreement checks, 40/40 each). The first classification of the IdP error page read the whole browser log, whose header
line names the test ACS of the scenario, and classified the five `acs-strict` runs as having no outcome; restricted to
the requests of the browser, it gives the error page. The findings of MSC Checker were not changed.
