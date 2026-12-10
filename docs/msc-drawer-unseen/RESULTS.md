# Unseen CVEs: results with the frozen profile

Profile, jar and models frozen in `../msc-drawer-full-coverage/FROZEN.json` (freeze commit e24527e1); predictions committed
before the runs in `../msc-drawer-full-coverage/PREDICTIONS.md`. The 14 CVEs were not used to run the profile before the
freeze; M6-M9 were designed after reading their advisories (Amendment 5 of `../msc-drawer-full-coverage/PROTOCOL.md`).
Each reproduced CVE: affected and fixed release, unchanged; 5 conforming runs and 5 attack runs per release; strict and
relaxed profile. "Detected" means that the requirement named in the prediction is violated in the attack runs of the
affected release and not in those of the fixed release. Per-case tables: `evaluation/<case>-results.md`.

| # | CVE / advisory | Releases (affected / fixed) | Requirement | Attack runs violating it, affected / fixed (strict; relaxed) | Conforming runs flagged (strict; relaxed) | Predicted | Measured |
|---|---|---|---|---|---|---|---|
| 1 | GHSA fastapi-users (login CSRF) | 15.0.1 / 15.0.2 | C7 | 5/5, 5/5; 5/5, 5/5 | 10; 0 | detected | not detected: 15.0.2 exchanges the code before the state check, so C7 holds on the fixed release too |
| 2 | Authlib cache (state not bound to the session) | 1.6.10 / 1.6.11 | C7 | 5/5, 0/5; 5/5, 0/5 | 0; 0 | detected | detected |
| 3 | GHSA-3gx8-q682-38mx roadiz/openid (nonce never checked) | 2.7.17 / 2.7.18 | C9 | 5/5, 0/5; 5/5, 0/5 | 10; 0 | detected | detected |
| 4 | GHSA-5w6h-pjw6-wvc6 Airflow Keycloak provider (login CSRF) | 0.6.0 / 0.7.0 | C23 | 0/5, 0/5; 0/5, 0/5 | 10; 5 | detected | not detected: C22 counts the Client's own back-channel discovery request to the AS as a message exchanged with the AS (design limitation, not fixed after the freeze); 0.6.0 sends an empty state, so the relaxed profile flags its conforming logins (C3, C7) |
| 5 | GHSA-3x39-62h4-f8j6 Mattermost (state token parsing) | 11.0.3 / 11.0.4 | - | not run | - | uncertain | not reproduced: OIDC works without a paid licence (11.0.3 enterprise image, checked), so the case stays in; the exploit path (colon-delimited state token, email_to_sso) could not be rebuilt from the advisory and the fix without a public proof of concept |
| 6 | GHSA-wg9x-qfgw-pxhj Feathers (forged profile at the callback) | 5.0.41 / 5.0.42 | C23 | 5/5, 0/5; 5/5, 0/5 | 10; 0 | detected | detected |
| 7 | GHSA-x445-f3h2-j279 Auth.js (cross-provider mix-up) | 4.24.14 / 4.24.15 | C21 | 5/5, 0/5; 5/5, 0/5 | 10; 0 | detected | detected |
| 8 | GHSA-c5mf-xmp2-59rc Authlib nonce_supported | - | - | not run | - | not detected | not run: implicit/hybrid flow, outside the models |
| 9 | GHSA-xv7q-fvmc-jx96 Vikunja (email fallback ignores email_verified) | 2.3.0 / 2.4.0 | C25 | 5/5, 5/5; 0/5, 0/5 | 10; 0 | uncertain | not detected: 2.4.0 logs the attacker in as a new account, which the protocol view cannot tell apart from the takeover in 2.3.0 |
| 10 | GHSA-62m9-f875-rqw6 GPUStack (unsigned SAMLResponse) | 2.2.1 / 2.2.2 | C23 | 5/5, 0/5; 5/5, 0/5 | 0; 0 | detected | detected |
| 11 | GHSA-w553-pwx6-3mg9 lightsaml (signature wrapping) | 4.7.0 / 4.7.1 | C23 | 5/5, 0/5; 5/5, 0/5 | 0; 0 | detected | detected |
| 12 | GHSA-q8r6-xj3f-wrrm SimpleSAMLphp (Response of another IdP) | 2.5.0 / 2.5.2 | C21 | 5/5, 0/5; 5/5, 0/5 | 0; 0 | detected | detected |
| 13 | GHSA-6929-8p9f-26jx simplesamlphp/saml2 (HTTP-Artifact) | - | - | not run | - | not detected | not run: the Response travels in the back-channel artifact resolution, which the Logger does not decode |
| 14 | GHSA-r7hw-jx6r-756g simplesamlphp/saml2 (HTTP-Artifact) | - | - | not run | - | not detected | not run: as 13 |

Summary: of the 14 CVEs, 11 were run and 7 are detected (2, 3, 6, 7, 10, 11, 12); 3 are not detected (1, 4, 9); 1 is
included but not reproduced (5); 3 are outside the models and were not run (8, 13, 14). Of the 9 CVEs predicted as
detected, 7 are detected and 2 are not (1, 4); the 2 uncertain predictions resolved as not reproduced (5) and not
detected (9). In the relaxed profile no conforming run is flagged except the 5 conforming runs of Airflow 0.6.0.
The strict profile flags conforming runs for missing state, nonce or HTTP Basic client authentication, as stated in its
definition.

Notes on the harness (no change to the frozen components):
- SAML: the attacker's browser does not open the application page by itself; the outcome is read outside the capture.
- GPUStack 2.2.2 rejects a Response without an AttributeStatement: the Keycloak client of this deployment adds an email
  attribute (`runner.ensure_saml_client(..., email_attribute=True)`); AppAccess is '/' (where the ACS redirects).
- SimpleSAMLphp: the SP trusts two IdPs (realms msc-study and msc-study-b); `trustedSigners` of this deployment lists both,
  as C1 lists the deployment's ACS.
- Auth.js: the delivered callback carries `iss`, as Keycloak's authorization response does (RFC 9207).
- Vikunja: Go's HTTP client never uses a proxy for 'localhost'; a socat container forwards the container's
  localhost:8080 to the Logger's back-channel listener.
- roadiz: run roadiz-2.7.18-code-injection-4 failed at OIDC discovery (2 s timeout of the library's HTTP client) and was
  repeated; the failed run is kept in `runs/_discarded/`.
