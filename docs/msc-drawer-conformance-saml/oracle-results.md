# Live SAML 2.0 scenarios on Keycloak 26 with an outcome classified without the checker

8 scenarios, 5 runs each. Outcome: classified from the log of the browser driver, with the response markers of the test SP and of the IdP, without reading the findings of the checker.

| Scenario | Runs | Interpreted outcome | Recorded response marker | Deviations reported by the checker |
|---|---|---|---|---|
| conforming | 5 | completed | 200 Login completed (SAML). | none |
| inresponseto-checked | 5 | rejected | 400 Invalid InResponseTo: request rejected. | constraint:C3, missing:T4, unexpected:Error |
| inresponseto-unchecked | 5 | completed | 200 Login completed (SAML). | constraint:C3, constraint:C8 |
| relaystate | 5 | completed | 200 Login completed (SAML). | constraint:C7 |
| acs-strict | 5 | idp_error | no login form ( 400 Sign in to msc-study  | constraint:C1, missing:T2, missing:T3, missing:T4, unexpected:Error |
| acs-lax | 5 | posted_to_test_acs | 0 connection failed (RemoteDisconnected) | constraint:C1, missing:T3, missing:T4 |
| unsigned | 5 | completed | 200 Login completed (SAML). | field:T2.ResponseSignature |
| drop-samlresponse | 5 | rejected | 400 Invalid SAMLResponse: request rejected. | constraint:C3, constraint:C4, field:T3.ID, field:T3.InResponseTo, field:T3.SAMLResponse, malformed:T3, missing:T4, unexpected:Error |

| Agreement check (iff, whole suite) | Runs in agreement / runs |
|---|---|
| C8 reported iff the SP completed the login with a Response whose InResponseTo was replaced (fault injected by the driver) | 40/40 |
| SP rejected the posted Response iff T4 is missing after C3 or a defect of T3 | 40/40 |
| C1 with a SAMLResponse (T2 present) iff the Response was sent to the out-of-list test ACS | 40/40 |
| C1 with T2 missing iff the IdP refused the AuthnRequest with an error page | 40/40 |
| C7 reported iff the RelayState was replaced (fault injected by the driver) | 40/40 |
| Missing ResponseSignature reported iff the IdP client does not sign (configuration of the scenario) | 40/40 |
