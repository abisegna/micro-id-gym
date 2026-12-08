# Draft comment for gogatekeeper/gatekeeper#793 (NOT posted)

Thanks for the quick change in #794 (commit 638bf480af, "Fix return from mismatch param error"). We re-ran the same scenarios with `quay.io/gogatekeeper/gatekeeper:5.2.0-rc2`
(digest `sha256:83794d21b7c8a53ac15b4475cb9f3f007980442873ca31201e423fdc7c02c67b`, arm64), with the same settings,
Keycloak 26.4.0 and harness as for 5.1.0: 5 runs each of a normal login, a callback with a forged `state`, a callback
without `state`, and a callback without `code`.

Result:

- Forged `state` (5/5) and missing `state` (5/5): Gatekeeper logs `state parameter mismatch` and answers 403, and **no
  longer sends the code to the token endpoint**: no `CODE_TO_TOKEN` / `CODE_TO_TOKEN_ERROR` event in the Keycloak event
  log and no token request in our capture (5.1.0: two token requests, two `CODE_TO_TOKEN_ERROR` events per run).
- Normal login (5/5): completes as before. Callback without `code` (5/5): 400, no token request, as before.

So in our set-up 5.2.0-rc2 no longer sends the token request after a mismatching or missing `state`. These runs cover one IdP
(Keycloak 26.4.0), one configuration and four scenarios, so they do not show that the change is complete. Recorded runs:
https://github.com/abisegna/micro-id-gym/tree/master/docs/msc-drawer-prospective-gatekeeper-5.2.0-rc2
