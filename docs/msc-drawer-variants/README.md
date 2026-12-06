# Legitimate variants of the login: false alarms of MSC Checker

Twelve variants of the OIDC Authorization Code Flow that the standards allow, on the Keycloak 26.4.0 of
`../msc-drawer-conformance-keycloak`, with a Client built on Authlib (`clients/variant_client.py`). No fault is injected.
The reference model, the configuration of Phases 1 and 2 (`config/oidc-keycloak-variants.json`, a copy of that of the
Keycloak evaluation), and MSC Checker are unchanged.

`evaluation/variants_eval.py` fixes for each variant, before the runs, whether it is inside the profile of the reference
model and which deviations the profile predicts: none for the ten variants inside the profile; `field:T4.Authorization`
and `malformed:T4` for a public Client; an alert, with items not predicted, for `response_mode=form_post`.
This file and the scripts were committed before the first run of MSC Checker on these traces; the driver was tested
with `--smoke`, which runs the logins and prints only the logs of the browser driver and of the Client.

```
python3 -I setup_realm.py                 # adds the Clients msc-rp-consent and msc-rp-public to the realm
python3 evaluation/variants_eval.py       # 12 variants x 5 runs; --reuse recomputes from the recorded runs
```

## Results

`evaluation/variants-results.md` (60 runs):

- Inside the profile, 35 of 50 runs raise no alert. Seven variants raise none in any run: the baseline, PKCE with a
  confidential Client, further parameters of the authorization request, a mistyped password, a second login with the
  session open at the IdP, a UserInfo request, and an RP-initiated logout.
- Three variants inside the profile raise an alert in every run, and all three are false alarms:
  - `abandoned-login`: the login that the user abandons is a session with only T1, reported as T2 to T5 missing;
  - `consent`: Keycloak sends the authorization response from its consent endpoint, which the Endpoint List of the
    Keycloak evaluation does not contain, so T2 is reported missing and the response as anomalous;
  - `refresh`: the refresh token grant goes to the token endpoint and is labeled as a second, malformed token request.
- Outside the profile, both variants raise an alert in every run, as predicted: a public Client has no `Authorization`
  header in the token request, and with `form_post` the authorization response is not a redirection.

MSC Checker and the configuration were not changed during these runs.

## After the revision of MSC Checker

The text above describes the evaluation with MSC Checker frozen at commit `68ce535`; its results are in
`evaluation/variants-results-frozen.md`, and its runs, checker report and configuration are those of commit
`ebf2cf1` (`git show ebf2cf1:docs/msc-drawer-variants/...`). After it, MSC Checker, the reference model and the
Endpoint List of `config/oidc-keycloak-variants.json` were revised (`../msc-drawer-checker-revision`), and the
twelve variants were run again: `runs/`, `evaluation/variants-results.md`, `variants-checker.json` and
`variants-report.json` are those of the new runs (50 of 50 runs inside the profile without alert).
