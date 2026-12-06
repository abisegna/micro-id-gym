# Standard profile: the recorded runs of the unmodified Clients, rechecked

In `../msc-drawer-conformance-apps` and `../msc-drawer-prospective`, MSC Checker reported a deviation in most
conforming logins of the eleven unmodified Clients, because the reference model is a profile stricter than the
standards: it requires the `state` and the `nonce`, and Client authentication with the `Authorization` header. This
experiment asks how many conforming logins are still reported when the profile requires only what RFC 6749 and
OpenID Connect Core make mandatory.

Nothing is run again. `standard_profile_eval.py` reads the 220 recorded event logs (7 + 4 Clients, four scenarios,
five runs each), derives the standard profile from the reference model of each Client, and applies the same MSC Checker
(jar SHA-256 `b188ecdf7171c123…`, commit `fcaa97d`) with the strict and with the standard profile.

The standard profile differs from the strict one only in this:

- model: `state` and `nonce` are not required in T1, `state` is not required in T2 and T3 (RFC 6749 §4.1.1 recommends
  the `state`; OIDC Core §3.1.2.1 leaves the `nonce` optional in this flow), and the `Authorization` header is not
  required in T4 (RFC 6749 §2.3.1 also allows the credentials in the body). Everything else stays, including the
  `Cache-Control` and `Pragma` headers of T5 (RFC 6749 §5.1, MUST) and the constraints C1–C7.
- Phase 2: the relevance criterion "header `Authorization`" of the token request is dropped. The pipeline is not run
  again: the script removes the anomaly `missing header Authorization` from the recorded token requests, which is what
  the pipeline would record without that criterion.

Predictions, fixed before the first run of MSC Checker with the standard profile (this file and the script were
committed and pushed first; the reports with the strict profile are those already published):

- S1: of the 55 conforming logins, exactly the 10 of Vouch Proxy and Gatekeeper are still reported, and only with
  `unexpected:anomalous` (the false alarm of the prospective test, which does not depend on the profile); the other 45
  are reported without deviations.
- S2: in each of the 220 runs, the report with the standard profile equals the report with the strict profile minus
  the codes of the dropped requirements (`field:T1.state`, `field:T1.nonce`, `field:T2.state`, `field:T3.state`,
  `field:T4.Authorization`, and `malformed:T4` when the missing header is the only anomaly of the token requests of
  the run).
- S3: C7 and a missing T4 are reported in the same runs with the two profiles, so H2 and H3 of the two experiments
  are unaffected.

Whatever the outcome, the results are reported as obtained.

```
python3 -I standard_profile_eval.py     # writes models/, standard-profile-results.md, standard-profile-report.json
```
