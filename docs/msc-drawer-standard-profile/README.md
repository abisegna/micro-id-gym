# Relaxed profile: the recorded runs of the unmodified Clients, rechecked

In `../msc-drawer-conformance-apps` and `../msc-drawer-prospective`, MSC Checker reported a deviation in most
conforming logins of the eleven unmodified Clients, because the reference model is a profile stricter than the
standards: it requires the `state` and the `nonce`, and Client authentication with the `Authorization` header. This
experiment asks how many conforming logins are still reported with a relaxed profile that drops these three
choices and keeps the others. RFC 6749 (Section 10.12) makes CSRF protection mandatory but leaves its means open
(`state`, PKCE, or `nonce`); the relaxed profile, which has no alternatives, therefore does not flag a Client without
any CSRF protection, such as passport-oauth2 when the `state` is removed.

Nothing is run again. `standard_profile_eval.py` reads the 220 recorded event logs (7 + 4 Clients, four scenarios,
five runs each), derives the relaxed profile from the reference model of each Client, and applies the same MSC Checker
(jar SHA-256 `b188ecdf7171c123…`, commit `fcaa97d`) with the strict and with the relaxed profile.

The relaxed profile differs from the strict one only in this:

- model: `state` and `nonce` are not required in T1, `state` is not required in T2 and T3 (RFC 6749 §4.1.1 recommends
  the `state`; OIDC Core §3.1.2.1 leaves the `nonce` optional in this flow), and the `Authorization` header is not
  required in T4 (RFC 6749 §2.3.1 also allows the credentials in the body). Everything else stays, including the
  `Cache-Control` and `Pragma` headers of T5 (RFC 6749 §5.1, MUST) and the constraints C1–C7.
- Phase 2: the relevance criterion "header `Authorization`" of the token request is dropped. The pipeline is not run
  again: the script removes the anomaly `missing header Authorization` from the recorded token requests, which is what
  the pipeline would record without that criterion.

Predictions, fixed before the first run of MSC Checker with the relaxed profile (this file and the script were
committed and pushed first; the reports with the strict profile are those already published):

- S1: of the 55 conforming logins, exactly the 10 of Vouch Proxy and Gatekeeper are still reported, and only with
  `unexpected:anomalous` (the false alarm of the prospective test, which does not depend on the profile); the other 45
  are reported without deviations.
- S2: in each of the 220 runs, the report with the relaxed profile equals the report with the strict profile minus
  the codes of the dropped requirements (`field:T1.state`, `field:T1.nonce`, `field:T2.state`, `field:T3.state`,
  `field:T4.Authorization`, and `malformed:T4` when the missing header is the only anomaly of the token requests of
  the run).
- S3: C7 and a missing T4 are reported in the same runs with the two profiles, so H2 and H3 of the two experiments
  are unaffected.

Whatever the outcome, the results are reported as obtained.

```
python3 -I standard_profile_eval.py     # writes models/, standard-profile-results.md, standard-profile-report.json
```

## Results

`standard-profile-results.md` (220 recorded runs, MSC Checker unchanged; the five runs of each cell gave the same
report):

- S1 held: with the relaxed profile, 10 of the 55 conforming logins are reported (45 with the strict profile), those
  of Vouch Proxy and Gatekeeper, with `unexpected:anomalous` only.
- S2 held in 220 of 220 runs.
- S3 held in 220 of 220 runs, for C7 and for a missing T4.

passport-oauth2, which sends no `state`, is reported without deviations in a conforming login and still with C3 and
C7 after a forged `state`. The profile was written after the reports with the strict profile were known, so S1–S3
follow from them; the recheck measures the share of the reports that is due to the strictness of the profile, not a
new property of MSC Checker.

# Second step: Vouch Proxy and Gatekeeper with a longer Endpoint List

The ten conforming logins still reported with the relaxed profile are false alarms of the configuration, not of the
profile: the Endpoint List of the prospective test listed only the login and callback paths of each application, and
MSC Checker reports a page outside the list when it carries a protocol value (the protected page of Gatekeeper, whose
redirection carries the `state`; the pages of Vouch Proxy that follow the callback, whose path contains the `state`).
An Endpoint List is part of the configuration that the security expert writes for a deployment, so the fix is there.
It cannot be applied to the recorded logs, because the list acts in Phase 1, so the two applications are run again:
4 scenarios × 5 runs each, 40 new runs on Keycloak 26.4.0, with the harness of the prospective test
(`endpoint_list_eval.py`, the changes are marked `CHANGE`):

- Endpoint List: `/auth/*` for Vouch Proxy and `/` for Gatekeeper, as endpoints of the Client;
- Gatekeeper gets an upstream that answers (a fixed page): in the prospective test it had none, and the page after the
  login returned 500, which a listed endpoint would turn into an `Error`. This changes the deployment, not the
  application or MSC Checker.

MSC Checker (jar SHA-256 `b188ecdf7171c123…`), the reference model and the images of the two applications are those
of the prospective test. The set-up was tested with `--smoke` (one conforming login per application, MSC Checker not
run). This is a correction made after seeing the false alarms: it does not replace the result of the prospective
test, which stays as published.

Predictions, committed and pushed before the 40 runs and before any run of MSC Checker on them:

- E1: with the relaxed profile, none of the 10 conforming logins is reported.
- E2: with the strict profile, the 10 conforming logins are reported with `field:T1.nonce` only.
- E3: with the relaxed profile, the report of each run is the one listed in `EXPECTED` in the script: that of the
  recheck above without `unexpected:anomalous`, and with `unexpected:Error` for the forged `state` on Vouch Proxy,
  whose error page is now a listed endpoint.
- E4: C7 is reported exactly in the runs of Gatekeeper with a forged or removed `state`, in which the IdP log shows a
  token request, and T4 is missing exactly in the runs without code-to-token events.

Whatever the outcome, the results are reported as obtained.

```
python3 -I endpoint_list_eval.py     # 2 Clients x 4 scenarios x 5 runs; --reuse recomputes from the recorded runs
```

## Results of the second step

`endpoint-list-results.md` (40 new runs; the five runs of each cell gave the same report): E1 held in 10 of 10
conforming logins, E2 in 10 of 10, E3 in 40 of 40, E4 in 40 of 40 for C7 and for a missing T4. With the relaxed profile
and the longer Endpoint List, no conforming login of the two applications is reported, and Gatekeeper is still
reported with C3, C6 and C7 after a forged or removed `state`, in agreement with the two rejected token requests in the
IdP log.

Taken together with the recheck above: of the 55 conforming logins of the eleven unmodified Clients, 45 are reported
with the strict profile, 10 with the relaxed profile, and none once the two Endpoint Lists are completed (45 from the
recorded logs, 10 from these new runs). The last step is a correction made after seeing the false alarms.

# Third step: the conforming logins of the software with known vulnerabilities (pre-registered 2026-12-07)

The 55 conforming logins above leave out those of the five pairs of releases of `../msc-drawer-known-cves` and
`../msc-drawer-conformance-authentik-saml` (50 logins). `cve_conforming_eval.py` checks them with the strict profile
(the model of each experiment) and with the relaxed profile derived as above, using the frozen MSC Checker; for
better-auth it uses the third configuration, the first in which a login can complete. Predictions, fixed before the
script was first run:

- R1: with the strict profile, exactly the 20 logins of fastapi-sso and better-auth are reported, only with
  `field:T1.nonce`, `field:T4.Authorization`, and `malformed:T4`; the 30 of Authlib, python-social-auth, and authentik
  are not.
- R2: with the relaxed profile, none of the 50 is reported.
- R3: pooled with the 55 logins above, 65 of 105 are reported with the strict profile and 10 of 105 with the relaxed.

```
MSC_JAR=/tmp/msc-fcaa97d.jar python3 -I cve_conforming_eval.py    # writes cve-conforming-results.md, -report.json
```

## Results of the third step

`cve-conforming-results.md`. R1, R2, and R3 held: with the strict profile, 20 of the 50 logins are reported, those of
fastapi-sso (`field:T1.nonce`) and better-auth (`field:T1.nonce`, `field:T4.Authorization`, `malformed:T4`); with the
relaxed profile, none. Pooled with the 55 logins of the eleven unmodified Clients, 65 of 105 conforming logins of 16
programs are reported with the strict profile and 10 of 105 with the relaxed one, all false alarms of Vouch Proxy and
Gatekeeper.
