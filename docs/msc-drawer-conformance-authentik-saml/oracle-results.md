# Live SAML scenarios on authentik (CVE-2026-94612), outcome classified without MSC Checker

6 scenarios, 5 runs each (30 runs). SP: authentik 2026.8.1 (vulnerable, :9100) and 2026.8.2 (fixed, :9101); IdP: Keycloak 26. Outcome: whether the browser reached the application as the victim (T4), from the driver log, without reading MSC Checker.

| Scenario | Release | Runs | Reached app (T4) | Deviations reported by MSC Checker |
|---|---|---|---|---|
| conforming | 2026.8.1 (vulnerable) | 5 | 5/5 | none |
| conforming | 2026.8.2 (fixed) | 5 | 5/5 | none |
| confusion-foreign-sp | 2026.8.1 (vulnerable) | 5 | 5/5 | constraint:C3, constraint:C8, missing:T2 |
| confusion-foreign-sp | 2026.8.2 (fixed) | 5 | 0/5 | constraint:C3, missing:T2, missing:T4, unexpected:Error |
| confusion-unsolicited | 2026.8.1 (vulnerable) | 5 | 5/5 | constraint:C3, constraint:C8, missing:T2 |
| confusion-unsolicited | 2026.8.2 (fixed) | 5 | 5/5 | constraint:C3, constraint:C8, missing:T2 |

| Agreement check (iff, whole suite) | Runs in agreement / runs |
|---|---|
| P1: the browser reached the application (T4) iff conforming, or an injected assertion whose binding the SP did not check completed the login | 30/30 |
| P2: MSC Checker reports C3 (InResponseTo) iff the run delivered an assertion not answering the AuthnRequest (any confusion run, either release) | 30/30 |
| P3: MSC Checker reports C8 (access despite C3) iff the SP completed such a login; T4 is missing iff it rejected it | 30/30 |
| P4: conforming runs conform (no deviation) on both releases | 30/30 |
