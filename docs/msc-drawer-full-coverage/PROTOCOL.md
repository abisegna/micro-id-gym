# Full coverage of the known vulnerabilities: development and unseen test

Committed before any change to MSC Checker for this study and before any candidate of the test set is examined.

## Why

In RQ3 (five CVEs, affected and fixed release), a requirement of the profile fixed in advance was reported only for
the affected release for three of five vulnerabilities. For the other two:

- **Authlib, CVE-2025-68158 (login CSRF).** The victim's browser opens the callback with the attacker's code and
  state; the capture holds no authorization request (T1) for that state. C3 (T3.state = T1.state) is then
  "not evaluable", so C7 (no token request after a violated C3) is never evaluated: the report lists T1 and T2 as
  missing in both releases, and T4/T5 as missing only in the fixed one. Cause: **the requirement is incomplete.**
  RFC 6749, Section 10.12, requires the Client to bind the state to the user-agent's authenticated state; a callback
  whose state was not issued in this browser session violates it.
- **python-social-auth, CVE-2026-115910 (foreign nonce accepted).** C8 (ID Token nonce = T1.nonce) is reported in
  both releases, since the IdP correctly issues the token of the injected code. The flaw is that the affected release
  then grants access, which is not a protocol message. T6 (access to a protected page of the Client) and C9 (no T6
  after a violated C8) express it, but were added after seeing the case. Cause: **a message missing from the trace
  and the model.**

## Change to the profile (made in this study, once)

- **M1.** C3 gains the flag `failIfOtherUnobserved`: when T3 carries a state and no T1 was observed in the session
  (and the session is not one that an unbound authorization request may belong to), C3 **fails** ("no authorization
  request with this state was observed") instead of being "not evaluable". C7 then applies unchanged. Source: RFC 6749
  Section 10.12; OIDC Core 1.0 Section 3.1.2.7 / 3.1.2.1 (state binding). The flag is set on C3 of every OIDC model.
- **M2.** T6 and C9 (model `reference-oidc-code-confidential-nonce-appaccess.json`) become part of the profile for
  every deployment in which the protected page of the Client is configured. Source: OIDC Core 1.0 Section 3.1.3.7,
  item 11 (the Client MUST verify the nonce; a Client that grants access after a mismatching nonce did not).

No other change. The count of requirements of the paper changes only by C9 (and T6), stated as such.

## Development set (seen; used to build the change)

The five CVEs of RQ3 and their stored traces (`docs/msc-drawer-known-cves/runs`, authentik in
`docs/msc-drawer-conformance-authentik-saml`), re-checked offline with the changed Checker. They are **development
cases** from now on, not validation. Criteria, all in the advisory scenario:

- D1: the requirement that names the flaw of the Client (C7 for fastapi-sso, better-auth, Authlib; C9 for
  python-social-auth; C8 Recipient for authentik) is reported in every run of the affected release.
- D2: it is reported in no run of the fixed release. Requirements that report the attack itself (C3, C8 of the OIDC
  nonce model), present in the trace of both releases because the attacker altered a message, are allowed in both
  and are counted separately.
- D3: the report names the message (event) and the party (the Client) of the violation.

## Regression on conforming logins (false alarms)

Every stored conforming login of the paper (the 105 of RQ4 and the conforming logins of the 40-Client measurement)
re-checked offline with the changed Checker and the models used originally, with M1 applied:

- R1: M1 adds no report to any conforming login (prediction: 0 new C3 or C7), except in a session whose T1 was not
  captured, which is listed by hand.
- R2: totals of flagged conforming logins with the strict and relaxed profile are reported before and after.

## Freeze

After D1–D3 and R1–R2, the jar and every model are hashed into `FROZEN.json`, committed and pushed **before** any
candidate of the test set is examined beyond the listing step below.

## Unseen test set

- **Source:** GitHub Advisory Database, reviewed advisories, published 2025-01-01 to 2026-12-09, ecosystems pip, npm,
  Go, Maven, NuGet, Composer, RubyGems, crates.io.
- **Listing (mechanical, committed as `CANDIDATES.md` before reading any advisory in full):** advisories whose summary
  or description matches `state`, `nonce`, `csrf`, `audience`, `recipient`, `issuer`, `redirect_uri` together with
  `oauth`, `openid`, `oidc`, or `saml`, ordered by publication date.
- **Inclusion, decided per candidate in order and recorded with the reason:** (a) the vulnerable party is a Client,
  Relying Party or Service Provider (library or application), not an IdP; (b) the flaw is a missing or wrong check, by
  that party, of a field of a protocol message (state, nonce, code, redirect URI, audience/recipient, issuer); (c) an
  affected and a fixed release can be installed and run locally against Keycloak 26.4.0; (d) not one of the five
  development CVEs.
- **Per included CVE, committed and pushed before its first measured run:** the scenario of the advisory, the model
  and configuration, and a prediction of the requirement reported for each release (or that none is, if the profile
  does not cover the flaw). Five runs per release and scenario; outcome from the IdP event log and the browser.
- **Reported as measured:** for how many included CVEs the predicted requirement separated the releases, including
  the ones it did not. A miss is not fixed in this study.

## Amendment 1 (2026-12-09, before the freeze)

The first implementation of M1 failed C3 whenever T1 was missing. The scan of the stored reports
(`evaluation/scan_c3.py`, 3128 reports) found 21 sessions where M1 could change C3: the 10 login-CSRF runs of Authlib,
10 mutated traces of the Keycloak evaluation in which the operator deletes T1 (capture loss, where the Client did
issue the state), and one holdout trace without a state. M1 was therefore narrowed: C3 fails only if, in addition,
**no earlier message of the capture carries the state of the callback** (for example the redirection of the Client
that issued it). With this rule the deleted-T1 traces are unchanged and the login-CSRF runs are reported.

## Results so far (development, regression)

- `evaluation/recheck.md`: MSC Checker before and after M1, same models: only the 10 Authlib login-CSRF runs change
  (C3 in all ten, C7 in the five of 1.6.5); the other 546 runs of the five CVEs, the 316 mutated traces and the 30
  holdout traces are unchanged.
- `evaluation/d-criteria.md`: D1-D3 met for all five CVEs (5/5 affected runs, 0/5 fixed runs, event named).
- `evaluation/regression.md`: 1915 stored runs of unmodified Clients (40-Client measurement, conformance
  applications and library Clients, prospective test), 0 changed by M1 (R1); 280 conforming logins on the strict
  models, 215 flagged before and after (R2).

## Amendment 2 (2026-12-09): M3, pushed authorization requests, before its runs

The relaxed profile still flags the conforming logins of 7 of the 40 Clients. Two are false alarms of the model: the
PAR Clients (ASP.NET Core OpenIdConnect, OpenIddict) send state, nonce and redirect URI in the back-channel pushed
request (RFC 9126), and the front-channel authorization request carries only client_id and request_uri.
**M3**: MSC Logger records the pushed request and its response (PAR endpoint, labels PushedAuthRequest and
PushedAuthResponse, field request_uri); MSC Checker checks T1 with the parameters of the pushed request whose response
returned the request_uri of T1 (RFC 9126, Section 4); the merged fields are not compared for location. Without a pushed
request in the capture nothing changes. These two Clients are development cases for M3.

Expected, before the rerun (`evaluation/par_rerun.py`, 4 scenarios x 5 runs per Client, measurement harness
unchanged otherwise): no item in the conforming logins with the relaxed profile; C7 exactly in the runs with a
successful code-to-token exchange after a forged or removed state (none expected); T4 missing exactly when the IdP
logs no code-to-token event.

## Amendment 3 (2026-12-10): results of M3, and M4-M5 before their runs

- M3 rerun (`par/`, 40 runs): OpenIddict, no item in the 5 conforming logins with the relaxed profile; C7 as predicted
  in 40/40 runs (no false C7). ASP.NET Core still showed T2 missing and T3 malformed: it uses the form_post response
  mode (code and state in a hidden HTML form posted to the Client). Its 20 runs are kept in `par/runs-m3`.
- **M4** (MSC Checker): outside the Endpoint List, a message whose `error` field is not a registered OAuth error code
  (RFC 6749, Section 11.4, and the codes of OIDC Core, RFC 6750, RFC 9126) is a page of the application and is
  ignored, as other pages outside the protocol already are. Regression against M1 (`evaluation/regression.md`,
  `recheck.md`): 162 + 25 runs change, all by removing `unexpected:anomalous` for application pages (Auth.js
  `OAuthCallback`, `state_mismatch`, `not found`, ...); nothing is added; D1-D3 still met for all five CVEs.
- **M5** (MSC Logger and MSC Checker): the hidden fields of an HTML form carrying `code`, `id_token` or `error` are
  recorded (OAuth 2.0 Form Post Response Mode); T2 accepts code and state in that form when T1 requested
  `response_mode=form_post`; the Phase 1 configuration allows POST on the callback. ASP.NET Core is rerun with M5
  (20 runs). Expected: no item in its conforming logins with the relaxed profile; C7 and T4 as in M3.
- Remaining flagged conforming logins of the 40 Clients with the relaxed profile (`evaluation/false-alarms.md`, before
  the M5 rerun): openid-connect-client and yii2-authclient (5 each), whose login fails with an error of the Client after
  the token request; sparkyfitness and zerobyte (1 each), runs in which the callback never arrived. These are logins
  that did not complete, reported as such, not false alarms of the profile.

## Amendment 4 (2026-12-10): results of M5; tool survey

- ASP.NET Core rerun with M5 (`par/runs`, 20 runs; the M3 runs are in `par/runs-m3`): no item in the 5 conforming
  logins with the relaxed profile; C7 and T4 as predicted in 20/20. Both PAR Clients: 40/40.
- `evaluation/false-alarms.md`: of the 200 conforming logins of the 40 Clients, 12 are flagged with the relaxed
  profile, all logins that did not complete (openid-connect-client and yii2-authclient, 5 each, error of the Client
  after the token request; sparkyfitness and zerobyte, 1 each, no callback). The 188 completed conforming logins
  have no item.
- `TOOLS-SURVEY.md`: which tools of the related work can be run on the five cases (read-only survey).

## Amendment 5 (2026-12-10): M6-M9, decided after reading the unseen advisories

Decision of the authors: extend the profile before the freeze with four requirements of the standards that the draft
predictions (`PREDICTIONS-DRAFT.md`) showed missing. They were chosen after reading the 14 advisories: the unseen CVEs
remain unseen for the runs, not for the design of these requirements, and the paper says so.

- **M6, binding to the provider.** OIDC C20: the callback arrives at the path of the redirect_uri of the authorization
  request (RFC 6749, Section 3.1.2; mix-up, RFC 9700, Section 4.4); C21: no token request after a violated C20.
  SAML C20: the Issuer of the Response received by the SP is the entity of the IdP whose single sign-on service
  received the AuthnRequest (a map in the model, like the registered ACS URLs of C1); C21: no access after it.
- **M7, SAML signatures.** The Logger verifies each XML signature of a Response with the certificate of its KeyInfo
  and records status, covered element, signer fingerprint and the number of Assertion elements. SAML C22: one
  Assertion, and a valid signature of the Response or of that Assertion by a certificate that the model trusts for
  the Issuer (`trustedSigners`, from the IdP's SAML descriptor) (SAML Core, Section 5; SAML Profiles, Section
  4.1.4.3); C23: no access after a violated C22. Not evaluable on captures made before M7.
- **M8, email_verified (strict profile only).** C24: if the ID Token carries an email, it carries email_verified true
  (OIDC Core, Section 5.1); C25: no access to the application after a violated C24. A stricter choice: the relaxed
  profile drops C24 and C25.
- **M9, callback that answers no flow of this browser.** C22: an earlier message of the session was exchanged with
  the AS (RFC 6749, Section 10.12); C23: no token request, no access and no token returned to the browser after it.

Results before the freeze (`evaluation/regression-m6.md`): 103 sets, 2511 stored runs re-checked against the jar of
M5; 546 conforming runs, none gains an item; C20 passes in 542 conforming runs (4 not evaluable: no request line), C22
in 527. Six non-conforming runs gain an item, all correct: 5 SAML runs whose posted Response was dropped (C20: no
Issuer), and holdout r3-08 (the callback opened directly, without a login: C22). D1-D3 still met for the five
development CVEs. A new SAML login against Keycloak (`m6-m9/m7-signature-conforming`) has a valid signature by the
realm certificate and conforms.

Profiles of the unseen test: strict = the current models; relaxed = the strict models without the required T1
state and nonce, T2/T3 state, T4 Authorization header (as in the measurement) and without C24-C25.

## Amendment 6 (2026-12-10): IdP-side vulnerabilities, decided after the v1 results

Decision of the authors: the study also covers flaws of the IdP / authorization server. Criterion (a) of the unseen
test excluded them; the 73 candidates excluded only under (a) are re-screened with criteria (a'), (b), (c) in
`SCREENING-IDP.md` (advisory text only): 15 included, 58 excluded. The listing (source, window, keywords) is unchanged.
These 15 advisories were read before the requirements below were written, so they are **not an unseen test**: they
are reported as a second development set, separately from the 14 Client/SP CVEs, and the paper says so.

Requirements added for the IdP side (profile v3), each from a MUST of the standards:

- **M10, redirect target.** Every redirect of the authorization endpoint that carries a response or an error to the
  Client goes to a redirect URI registered for that client_id, by exact string comparison (RFC 6749, Sections 3.1.2.2,
  3.1.2.4 and 4.1.2.1: if the redirect URI is invalid the AS MUST NOT redirect; RFC 9700, Section 4.1.3). SAML: the
  Response is sent to an ACS URL registered for the Issuer of the AuthnRequest (SAML Profiles, Section 4.1.4.1).
- **M11, code bound to the client.** No successful token response for a code issued to another client_id (RFC 6749,
  Section 4.1.3).
- **M12, PKCE.** No successful token response unless the code_verifier is 43-128 characters of the allowed set and
  matches the code_challenge of the authorization request, and none for a code already presented in an earlier token
  request (RFC 7636, Sections 4.1 and 4.6; RFC 6749, Section 4.1.2: a code MUST NOT be used more than once).
- **M13, signed AuthnRequest.** When the model requires signed AuthnRequests for an SP, no Response after an
  AuthnRequest without a valid signature by a certificate trusted for that SP (SAML Core, Section 3.4.1; SAML
  Metadata, `AuthnRequestsSigned`).
- **M14, scopes of the client.** No ID Token for a client whose registered scopes do not include openid (OIDC Core,
  Section 3.1.2.1; the registered scopes are model parameters, like the registered redirect URIs).
- **M15, audience.** The audience of an access token is a resource requested in the authorization request and in the
  token request (RFC 8707, Section 2.2).

Per CVE, committed before its first measured run: scenario, model, configuration and predicted requirement
(`PREDICTIONS-IDP.md`). Five runs per release and scenario; misses reported. The comparison tools that test the IdP
side (OIDF Conformance Suite OP plans, OAuch; PORTA only for brokers it supports) are run on the same releases where
they apply.
