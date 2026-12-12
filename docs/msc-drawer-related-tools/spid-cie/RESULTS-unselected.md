# SPID / CIE unselected sample (10 consecutive attempts per cell, no retry, no outcome filter)

Same environment, models, jar (`frontend/msc-logger-2/msc-logger-2.jar`), `xsw` transform and 1.3 s delay as
`RESULTS.md`. Here **every** attempt is kept: `runs-unselected/<spid|cie>/<cell>/attempt-NN/` with its own
`events.jsonl`, `browser.log`, `proxy.log`, `checker-report.json`. Nothing was discarded or overwritten.

"reached ACS" = the SAMLResponse was posted to the SP ACS (an `acs_final=<code>` line is present), i.e. the login
flow completed up to the ACS post. C22/C23 counts are given over ALL attempts and over reached-ACS attempts.

## CVE-2025-24894 SPID

| Release | Scenario | Attempts | authenticated | rejected | other | reached ACS | C22 (all) | C23 (all) | C22 (reached) | C23 (reached) |
|---|---|---|---|---|---|---|---|---|---|---|
| 3.3.0 (affected) | conforming | 10 | 10 | 0 | 0 | 10/10 | 0/10 | 0/10 | 0/10 | 0/10 |
| 3.3.0 (affected) | xsw | 10 | 10 | 0 | 0 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 |
| 3.4.0 (fixed) | conforming | 10 | 10 | 0 | 0 | 10/10 | 0/10 | 0/10 | 0/10 | 0/10 |
| 3.4.0 (fixed) | xsw | 10 | 0 | 10 | 0 | 10/10 | 10/10 | 0/10 | 10/10 | 0/10 |

## CVE-2025-24895 CIE

| Release | Scenario | Attempts | authenticated | rejected | other | reached ACS | C22 (all) | C23 (all) | C22 (reached) | C23 (reached) |
|---|---|---|---|---|---|---|---|---|---|---|
| 2.0.4 (affected) | conforming | 10 | 10 | 0 | 0 | 10/10 | 0/10 | 0/10 | 0/10 | 0/10 |
| 2.0.4 (affected) | xsw | 10 | 10 | 0 | 0 | 10/10 | 10/10 | 10/10 | 10/10 | 10/10 |
| 2.1.0 (fixed) | conforming | 10 | 10 | 0 | 0 | 10/10 | 0/10 | 0/10 | 0/10 | 0/10 |
| 2.1.0 (fixed) | xsw | 10 | 0 | 10 | 0 | 10/10 | 10/10 | 0/10 | 10/10 | 0/10 |

## Separation check

No affected-release xsw attempt was rejected, and no fixed-release xsw attempt was accepted. No attempt fell in the "other" bucket (every attempt reached the ACS post).


## Deployment models

`models/spid-deployment.json` and `models/cie-deployment.json` describe these two deployments: the AuthnRequest is sent
with the HTTP-POST binding and, for CIE, names the assertion consumer service by index. Each attempt was checked again
with them (`checker-report-deployment.json`): the 40 conforming logins conform; in the attack runs C22 is violated on
both releases and C23 in 10/10 on the affected release and 0/10 on the fixed one, for both products.
