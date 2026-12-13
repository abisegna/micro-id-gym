# w8: WS-Federation wctx round-trip (W8/W9) and the Apache Fediz login CSRF

Tag w8. Detects the WS-Federation login CSRF of Apache CXF Fediz: CVE-2017-12631 / GHSA-fv7x-4hpc-hf9f
(fediz-spring, -spring2, -spring3) and CVE-2017-7661 / GHSA-whw7-h25v-9qvx (fediz-jetty8, -jetty9, -spring2).
The shipped W1-W7 check wreply, token Issuer, Audience, the signature, and that the served account is the signed
subject; none checks that the sign-in response answers the sign-in the session started. W8/W9 add that check.

## 1. Spec basis (verified)

OASIS Standard, *Web Services Federation Language (WS-Federation) Version 1.2*, 22 May 2009.
URL read (HTTP 200, 2026-12-13): http://docs.oasis-open.org/wsfed/federation/v1.2/os/ws-federation-1.2-spec-os.html

- Section 13.2.1 (Parameters), wctx: "This OPTIONAL parameter is an opaque context value that MUST be returned
  with the issued token if it is passed in the request."
- Section 13.6.2 (Returning Security Tokens): "The OPTIONAL wctx field MUST be identical to the wctx field from the
  incoming SignIn message that evoked this response."
- Section 13.6.1 (Requesting Security Tokens): "The OPTIONAL wctx field is provided for Resource IP/STS's use and
  MUST be returned by Requestor IP/STS unchanged."

## 2. Logger

No Logger source change was needed. The generic parameter recorder (`Pipeline.addParams`) already records any
parameter named in the run configuration's `metadata` list, in the query string (T1 sign-in request), the response
HTML form (T2, via `Saml.formFields`, the same path that records the response-form wctx near `Saml.java:468`) and
the posted body (T3). The WS-Fed configs list `wctx` in `metadata`, so T1/T2/T3 wctx are recorded already; verified
against the HEAD-source jar by the new `WsFedWctxTest`. The shipped jar therefore needs no rebuild for W8; it was
left unchanged (the working-tree jar belongs to another task and was not touched).

Tests added: `frontend/msc-logger-2/test/eu/fbk/msclogger/WsFedWctxTest.java` (recording of T1/T2/T3 wctx; W8/W9
pass/fail/not-evaluable, incl. the login-CSRF capture with no victim sign-in request). `build.sh` runs it.

## 3. Model (reference-wsfed-sso.json, W1-W7 unchanged)

    {"id":"W8","type":"equal","field":"T3.wctx","other":"T1.wctx","optional":true,"failIfOtherUnobserved":true,
     "description":"... WS-Federation 1.2, Section 13.2.1 ... Section 13.6.2 ... (login CSRF: CVE-2017-7661,
     CVE-2017-12631)."}
    {"id":"W9","type":"absentIfViolated","transition":"T4","violated":"W8",
     "description":"no access to the application after a sign-in response that does not return the wctx of the
     sign-in request of this session"}

`optional:true` -> not violated when the RP sent no wctx (same convention as S26). `failIfOtherUnobserved` -> when
the response carries a wctx that no sign-in request and no earlier message of the capture carries (the login-CSRF
case: the victim never sent a sign-in request), W8 fails. W9 is the absentIfViolated companion of W8 (as W4/W6).

## 4. Build / tests

`build.sh` (clean HEAD checkout + the W8 model and the new test): PASS 186 -> 201, FAIL 0 -> 0. WsFedWctxTest:
ALL WSFED WCTX TESTS PASSED.

## 5. Regression gate

`regress_w8.py`: HEAD jar + HEAD models  vs  HEAD-source jar + tree models, every stored capture under
`docs/msc-drawer-extension` (1499 .jsonl with events) x every shipped `reference-*.json`.
reference-token-presentation.json is compared with the HEAD copy on both sides (another task edits it in the tree).
Result (`regress-w8.json`): 11 models identical (raw_differ 0). reference-wsfed-sso.json: raw_differ 1499, all
explained, unexplained 0 -- every difference is the added W8/W9 rows, status **not evaluable** on all 1499 captures
(no stored capture records a non-empty T1.wctx round-trip: the prior WS-Fed captures have no wctx in T1 and an empty
one in T2/T3). No capture has W8/W9 evaluable, so no stored verdict changes.

## 6. Attack (official Apache CXF Fediz, Maven Central)

RP: `springWebapp` example war (fediz-spring) on Tomcat 8.5 / Temurin JDK 8, context `/fedizhelloworld`.
Affected 1.4.2, fixed 1.4.3 (the only lib difference between the two wars is fediz-core/fediz-spring 1.4.2->1.4.3;
the fix is `FederationAuthenticationFilter.verifySavedState`: 1.4.2 skips the state check when the session or the
saved context is null, 1.4.3 rejects). IdP: local WS-Fed passive-requestor minting a signed SAML 2.0 token with the
Fediz role claim (throwaway key, generated at run time). Harness deviations, documented: Spring's own CSRF filter
disabled (`<sec:csrf disabled="true"/>`) and the security schema bumped 3.2->4.2 so the shipped 4.2 libs load (the
war as shipped cannot start); the truststore mounted at the Tomcat CWD (1.4.3 resolves `ststrust.jks` from there).
Neither touches the code under test.

Attack = the advisory's login CSRF (systest testCSRFAttack2): the attacker logs in as `bob`, their IdP auto-POST
form (fresh token per victim) is posted in the victim's fresh browser to `j_spring_fediz_security_check`; a real
browser follows the RP only if it accepted the response. 5 attack + 5 conforming per release, verdicts from each
run's raw `checker-report.json` (`runs/<rel>-<scenario>-<n>/`).

| release | conforming (5) | attack (5) |
|---|---|---|
| 1.4.2 affected | W8 pass, W9 pass (nothing violated) | **W8 fail, W9 fail** (served as `bob`, HTTP 200) |
| 1.4.3 fixed    | W8 pass, W9 pass (nothing violated) | W8 fail, **W9 pass** (RP rejects, HTTP 401, no access) |

W5 (trusted signature) passes in every run, attack included: the attacker uses a genuine IdP-signed token, so the
payload is not bad on the wire -- the separation is entirely the wctx check. **W9 is the discriminator** and meets
the paper's criterion: violated in 5/5 attack on 1.4.2, 0/5 attack on 1.4.3, 0/10 conforming. W8 fires in both
attack cells (5/5 and 5/5): the honest statement that MSC Drawer flags the attacker's unbound sign-in response on
the wire whether or not the RP catches it (cf. A13's W5). Verified: on 1.4.2 the victim's fresh browser is
authenticated as `bob` ("User Principal: bob"); on 1.4.3 the same response is rejected.

## 7. Cleanup / leftovers

Containers `msc-w8-rp`, `msc-w8-idp` removed. Images pulled and removed: `tomcat:8.5-jdk8-temurin`,
`tomcat:9-jdk11-temurin` (node/maven images were pre-existing, kept). Keycloak and other agents' containers/ports
untouched; nothing left on 11200-11249. Scratch (not in repo): wars, node_modules, truststore, IdP key/cert,
attacker-form tokens. Files here: scripts, per-run config/events/checker-report/browser.log, summaries, regression.
