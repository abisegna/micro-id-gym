# Known vulnerabilities rechecked with the unchanged models

Two of the five known vulnerabilities were checked with a model adapted to the case:

- python-social-auth (CVE-2026-115910, `README-social-auth.md`): the nonce model plus T6 (the access to the
  application) and C9 (`absentIfViolated T6 C8`), with a configuration that labels GET `/me/` as T6;
- authentik (CVE-2026-94612, `../msc-drawer-conformance-authentik-saml/README-authentik.md`): the SAML model with
  RelayState and C7 dropped, since this SP sends no RelayState.

This recheck asks what the models of the evaluation, unchanged, report on the same recorded runs. No run is
repeated: MSC Checker is applied to the `events.jsonl` already committed (40 runs of python-social-auth, 30 of
authentik). It is fixed here, with its predictions, before MSC Checker is run with these models.

Frozen:

- MSC Checker: commit `fcaa97d`, jar SHA-256 `b188ecdf7171c123fd9c1c10d4a1dbe756be93af0e0e9f70b1aaede490ee07b2`
  (`../msc-drawer-prospective-dex/frozen/`, not in git; the script refuses another jar).
- Models, unchanged except C1, the registered redirect URI or ACS URL, which names the deployment and is set for
  every Client of the evaluation:
  - OIDC nonce model `frontend/msc-logger-2/config/reference-oidc-code-confidential-nonce.json`
    (SHA-256 `f0f37ae0b2cd54f4…`), C1 = `http://localhost:5050/complete/oidc-kc/`;
  - OIDC base model `frontend/msc-logger-2/config/reference-oidc-code-confidential.json` (`e0e6b86bb4e4c8dc…`),
    the same C1;
  - SAML model of the evaluation `../msc-drawer-conformance-saml/reference-saml-sso.json` (`d0af10d8fc4f5fdf…`),
    C1 = the two ACS URLs of authentik (ports 9100 and 9101).
- Events: for python-social-auth, the events labelled `AppAccess` (GET `/me/`) are removed before the check, since
  the configuration of the evaluation does not list `/me/`: MSC Logger would record that request as an
  unclassified event outside the Endpoint List, which MSC Checker ignores. All other events are used as recorded.
  For authentik, the events are used as recorded: the SAML model of the evaluation already has T4 (the access to
  the application) and C8.

## Predictions, fixed before the check

Written by `evaluation/make_unchanged_predictions.py` into `evaluation/unchanged-predictions.json` from the
published reports (`evaluation/social-auth-report.json`, `../msc-drawer-conformance-authentik-saml/oracle-report.json`),
and committed with this file.

python-social-auth, nonce model (40 runs):

- U1: every report equals the published one without `constraint:C9` and `missing:T6`. Hence C8 is reported in the
  ten `nonce-foreign-valid` runs of both releases, and in that scenario the two releases differ only by
  `unexpected:Error` (the error page of 6.2.0); no item says that 6.1.1 let the browser into the application.

python-social-auth, base model (40 runs):

- U2: every report equals the published one without `constraint:C8`, `constraint:C9` and `missing:T6`. The code
  injection then shows only as `missing:T2`, in both releases.

authentik, SAML model of the evaluation (30 runs):

- U3: every report equals the published one plus `field:T1.RelayState` and `field:T3.RelayState`, and plus
  `field:T2.RelayState` in the runs where T2 is observed (the ten conforming runs); C7 is not evaluable (both
  RelayState values absent). Hence C3 and C8 are reported in the same runs as with the adapted model, and C8
  still separates 2026.8.1 from 2026.8.2 in `confusion-foreign-sp`; the ten conforming logins are no longer
  reported without deviations.

Whatever the outcome, MSC Checker, the models and the predictions are not changed; results are reported as
obtained, and every difference from the predictions is inspected and classified.

```
python3 -I docs/msc-drawer-known-cves/evaluation/make_unchanged_predictions.py   # before the check
MSC_JAR=docs/msc-drawer-prospective-dex/frozen/msc-logger-2-fcaa97d.jar \
  python3 -I docs/msc-drawer-known-cves/evaluation/unchanged_model_eval.py      # writes unchanged-results.md
```

## Results

`evaluation/unchanged-results.md` (MSC Checker, the models and the predictions were not changed): **U1 40/40, U2
40/40, U3 30/30**.

- python-social-auth, nonce model: the code injection is reported as C8 (the ID Token carries a `nonce` that the
  authorization request did not send) in all ten `nonce-foreign-valid` runs, on the vulnerable and on the fixed
  release alike. The two releases differ only by the error page of 6.2.0; the report does not say that 6.1.1 let
  the browser into the application, which is what T6 and C9 added.
- python-social-auth, base model: the injection shows only as the missing authorization response (T2), on both
  releases.
- authentik, SAML model of the evaluation: C3 and C8 are reported in the same runs as with the adapted model, so
  C8 still separates 2026.8.1 from 2026.8.2; every run, including the ten conforming logins, is also reported for
  the RelayState that this SP does not send.
