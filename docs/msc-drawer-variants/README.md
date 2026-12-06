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
