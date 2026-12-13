# Run-time protection tools (WPSE, Bulwark service-worker monitor) on the remaining browser-side Client advisories

Run 2026-12-13, extension of `RESULTS.md` (2026-12-12) to the browser-side Client advisories of the MSC Drawer population.
Same question and the same criterion as `RESULTS.md`: for an advisory, the tool's own verdict or blocking action must differ
between the affected and the fixed release of its Client, with the advisory's attack. Blocking the attack on both releases is a
protection, not a distinction. "Not run" is never counted as "does not detect". Counts are from `runs/*/*/run.json` by
`make_tables_all.py`; every attempt that is a measurement is kept; attempts that are not measurements are in `runs/_discarded-all/`.

## 1. Summary

Tools: WPSE 0.4 (Chromium 136, as in `RESULTS.md`) and Bulwark's generated service-worker monitor for an OAuth RP (as in
`RESULTS.md`). Bulwark's IdP proxy monitor is not run here: the new cases are Client advisories, and that monitor sits on the IdP.
"Without monitor" is the same browser and scenario with no tool (`none`).

| Advisory (paper / unseen number) | Releases (affected / fixed) | Attack scenario | WPSE: affected / fixed | Bulwark SW: affected / fixed | Differs: WPSE | Differs: Bulwark SW |
|---|---|---|---|---|---|---|
| CVE-2025-14546 fastapi-sso (D1) | 0.18.0 / 0.19.0 | state-forged, state-removed, login-csrf | blocked / blocked | 418 / 418 | no | no |
| CVE-2025-68158 Authlib (2, D2) | 1.6.5 / 1.6.6 | login-csrf | blocked / blocked | 418 / 418 | no | no |
| CVE-2026-67335 better-auth (D3) | 1.6.1 / 1.6.2 | state-forged, login-csrf | blocked / blocked | 418 / 418 | no | no |
| CVE-2026-115910 python-social-auth (D4) | 6.1.1 / 6.2.0 | code-injected (nonce) | allowed / allowed | allowed / 418 after the Client's answer | no | yes, artifact (see 3) |
| GHSA fastapi-users (1) | 15.0.1 / 15.0.2 | login-csrf | blocked / blocked | 418 / 418 | no | no |
| GHSA-jj8c-mmj3-mmgv Authlib cache (unseen 2) | 1.6.10 / 1.6.11 | login-csrf | blocked / blocked | 418 / 418 | no | no |
| GHSA-3gx8-q682-38mx roadiz/openid (3) | 2.7.17 / 2.7.18 | code-injected (nonce) | allowed / allowed | allowed / 418 after the Client's answer | no | yes, artifact (see 3) |
| GHSA-5w6h-pjw6-wvc6 Airflow Keycloak provider (4) | 0.6.0 / 0.7.0 | login-csrf | blocked / blocked | 418 / 418 | no | no |
| GHSA-wg9x-qfgw-pxhj Feathers (6) | 5.0.41 / 5.0.42 | forged profile at the callback | allowed / allowed | 418 / 418 | no | no |
| GHSA-c5mf-xmp2-59rc Authlib nonce_supported (8) | 1.8.0 / 1.9.0 | code-injected (nonce) | allowed / allowed | allowed / 418 after the Client's answer | no | yes, artifact (see 3) |
| GHSA-xv7q-fvmc-jx96 Vikunja (9) | 2.3.0 / 2.4.0 | email-fallback | not run | not run | not run | not run |
| GHSA-x445-f3h2-j279 next-auth (7) | 4.24.14 / 4.24.15 | mix-up | not run | not run | not run | not run |
| GHSA-3x39-62h4-f8j6 Mattermost (5) | 11.0.3 / 11.0.4 | - | not run | not run | not run | not run |
| SAML Service Providers (10-16 of the paper; GPUStack, lightsaml, SimpleSAMLphp, SPID, CIE, and the artifact cases) | - | - | not run | not run | not run | not run |

Reading:
- Ten browser-side Client advisories were run (the five of `RESULTS.md` and five new). With no monitor the advisory's attack
  has a visible effect on the affected release and not on the fixed one in nine of them (column "Without monitor" in section 4:
  the attacker is logged in, or a forged profile gives a token, on the affected release, and the fixed release rejects or answers
  401). The exception is better-auth's login-csrf scenario, which gives the same error on both releases; its state-forged scenario does differ.
- WPSE: no difference on any of the ten. It blocks six of them on both releases (the state and login-CSRF attacks: fastapi-sso,
  Authlib, better-auth, fastapi-users, Authlib cache, Airflow) and lets four through on both (the nonce and profile attacks:
  python-social-auth, roadiz, Authlib nonce, Feathers).
- Bulwark SW: no difference on seven. On seven it blocks the attack on both releases (418 on both). On three (python-social-auth,
  roadiz, Authlib nonce) the verdict differs literally, but only because on the fixed release the Client answers the
  callback with a non-200 page and the monitor replaces that answer by its own 418 page. The monitor forwards the callback on
  both releases; the difference is the Client's answer, not a check of the monitor. Same reading as `RESULTS.md` for python-social-auth.
- Not run: Vikunja, next-auth, Mattermost and the SAML cases (section 5). No claim is made for them.

## 2. Sources and cases

Population: the Client rows of the MSC Drawer matrix (the attack table of the paper's supplement: Clients 1-16 and D1-D4) and the Client-party rows of
`_rs-work/list/SCREENING-V2.md`. Browser-side Client advisories that have a deployment in this repository (`msc-drawer-unseen/clients`,
`msc-drawer-known-cves`) were run; the others are listed in section 5 with their obstacle.

Deployments reused, unchanged, with the same Keycloak realm (`msc-study`, Keycloak 26.4.0 on localhost:8080 as in `RESULTS.md`):
- authlib-cache 1.6.10/1.6.11 (venvs of `msc-drawer-unseen`), roadiz 2.7.17/2.7.18 (`clients/roadiz/<rel>`, `php:8.3-cli`),
  Feathers 5.0.41/5.0.42 (`clients/feathers/<rel>`, `node:24-bookworm`), Authlib nonce 1.8.0/1.9.0 (venvs of `msc-drawer-unseen`).
- Airflow 3.1.3 with the Keycloak provider 0.6.0 / 0.7.0: images built from the unchanged `clients/airflow/Dockerfile`
  (`msc-mon-airflow:0.6.0`, `msc-mon-airflow:0.7.0`, build arguments AIRFLOW=3.1.3, AIRFLOW_VERSION=3.1.3, PROVIDER=<release>).
  The base image `apache/airflow:3.1.3-python3.12` is the official one, pulled from Docker Hub.
- Images and packages are the official releases of each product (unseen runs: same versions). The tool code is the one of
  `RESULTS.md` (WPSE 0.4 from the Wayback copy with the published SHA-256; Bulwark monitor generated from
  `secgroup/bulwark-experiments`; code in the scratch directory of `RESULTS.md`).

Harness (new files; the tracked and existing harness files are unchanged):
- `monitors_eval.py`: the existing harness, used unchanged (its one(), scenarios, redaction, run.json). It was run with
  `RT_PORT=10400`, `SHIM_PORT=10401` (ports of the range 10400-10499 only).
- `harness_ext.py`: loads `monitors_eval.py` and inserts three scenario branches before the existing `code-injected` branch:
  `forged-profile` (Feathers), `email-fallback` (Vikunja) and `mixup` (next-auth). No other text is changed.
- `monitors_eval_all.py` (Client cases on the host or in a container whose network namespace is shared with a socat container that
  forwards `localhost:8080` to the host's Keycloak, as the better-auth and Vikunja cases of the unseen runs do; no MSC Logger);
  `monitors_eval_airflow.py`, `monitors_eval_more.py` (Authlib nonce, Vikunja), `monitors_eval_nextauth.py`.
- `make_tables_all.py`: tables of this file.

Changes that are not the product's own code (all on the Client's port, as the existing better-auth case does for its own
address): the redirect URI and listener of roadiz (`index.php`, `localhost:5050` -> `localhost:10400`), of Feathers (`app.js`,
`5050` -> `10400`), and of Vikunja (`config.yml`, `localhost:5090` -> `localhost:10400`); these copies are bind-mounted over the
originals in the run's scratch directory. Vikunja's database is on a tmpfs as in the unseen run.

Scenarios (as in `RESULTS.md`, plus the three of `harness_ext.py`): `conforming`; `login-csrf` (the attacker logs in in another
session and the victim's browser opens the attacker's callback); `code-injected` (the attacker's code, bound to the attacker's
nonce, is delivered with the victim's state); `forged-profile` (the request of the Feathers advisory: a callback with a profile
naming the victim's subject, no login); `email-fallback` (Vikunja: a local account with the victim's email is registered by the
API outside the capture; the browser logs in at Keycloak as the attacker, whose unverified email is the victim's); `mixup`
(next-auth; not run, see 5).

One run per cell for the new cases (attack and conforming, both releases, each tool). The Keycloak deployment, the JAR of
the MSC Logger and the frozen profile are not used by these runs.

## 3. Reading the tables

- Blocking on both releases is a protection and is not counted as a difference (the criterion). Blocking the conforming login
  is a different matter: WPSE blocks the conforming login of Airflow 0.6.0 (its authorization request has an empty `state`; the
  block is at the response of the authorization request) and of Feathers (its authorization request has no `state`; the
  `keycloak_explicit_nostate` specification blocks the response of Keycloak's login page on both releases). These are blocks of
  flows that are conforming, not of the advisory's attack; they are reported in section 4 and are not counted in section 1.
  The Airflow 0.6.0 conforming block is a difference between releases (0.6.0 blocked, 0.7.0 allowed), caused by the empty state
  of the affected release; the login-csrf attack is blocked on both releases, so it is not a detection of that attack.
- Bulwark's "418 after the Client's answer" (python-social-auth, roadiz, Authlib nonce): the Client's own page on the fixed
  release is a rejection, and the monitor answers 418 in its place. Counted as literal difference in the criterion; described
  as an artifact of the Client's answer, not a check of the monitor. A monitor that forwarded the Client's rejection would
  show no difference.
- The Feathers forged-profile request is accepted by WPSE on both releases (no login is started in that browser, so there is no
  state for WPSE to check; the Client on the affected release issues a token, on the fixed one answers 401).
- The attack of the Authlib nonce advisory is reproduced in the code flow with a Keycloak hard-coded claim `nonce_supported=false`
  on the Client's Keycloak client (as the unseen run; `mapper()` of `authlib_nonce_eval.py`, copied into `monitors_eval_more.py`
  because importing that module runs its evaluation).

## 4. Per-run tables

Conforming runs (baseline; per release, per tool) and attack runs. Columns: tool action on the affected and on the fixed release,
whether it differs, the Client's final page and the number of token requests Keycloak received (events of the Client's client id).
Counts "(k/n)" are the attempts; "no monitor" is the `none` tool.

| Advisory | Case | Scenario | Tool | Affected: tool action | Fixed: tool action | Action differs | Affected: Client outcome | Fixed: Client outcome | Attempts (aff+fixed) |
|---|---|---|---|---|---|---|---|---|---|
| CVE-2025-14546 fastapi-sso (state) | fastapi-sso 0.18.0 / 0.19.0 | conforming | wpse | allowed (3/3) | allowed (2/2) | no | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (3/3) | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (1/2) / Logged in as tester tester@example.org Alice Tester; token requests at IdP: 2 (1/2) | 3+2 |
| CVE-2025-14546 fastapi-sso (state) | fastapi-sso 0.18.0 / 0.19.0 | conforming | bulwark-sw | allowed (3/3) | allowed (2/2) | no | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (3/3) | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (2/2) | 3+2 |
| CVE-2025-14546 fastapi-sso (state) | fastapi-sso 0.18.0 / 0.19.0 | conforming | none | no monitor (2/2) | no monitor (1/1) | no | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (2/2) | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (1/1) | 2+1 |
| CVE-2025-68158 Authlib (login CSRF, state) | authlib-csrf 1.6.5 / 1.6.6 | conforming | wpse | allowed (2/2) | allowed (2/2) | no | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (2/2) | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (2/2) | 2+2 |
| CVE-2025-68158 Authlib (login CSRF, state) | authlib-csrf 1.6.5 / 1.6.6 | conforming | bulwark-sw | allowed (1/1) | allowed (1/1) | no | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (1/1) | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (1/1) | 1+1 |
| CVE-2025-68158 Authlib (login CSRF, state) | authlib-csrf 1.6.5 / 1.6.6 | conforming | none | no monitor (1/1) | no monitor (1/1) | no | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (1/1) | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (1/1) | 1+1 |
| CVE-2026-67335 better-auth (state) | better-auth 1.6.1 / 1.6.2 | conforming | wpse | allowed (1/1) | allowed (1/1) | no | Login completed (session for tester@example.org); token requests at IdP: 1 (1/1) | Login completed (session for tester@example.org); token requests at IdP: 1 (1/1) | 1+1 |
| CVE-2026-67335 better-auth (state) | better-auth 1.6.1 / 1.6.2 | conforming | bulwark-sw | allowed (1/1) | allowed (1/1) | no | Login completed (session for tester@example.org); token requests at IdP: 1 (1/1) | Login completed (session for tester@example.org); token requests at IdP: 1 (1/1) | 1+1 |
| CVE-2026-67335 better-auth (state) | better-auth 1.6.1 / 1.6.2 | conforming | none | no monitor (1/1) | no monitor (1/1) | no | Login completed (session for tester@example.org); token requests at IdP: 1 (1/1) | Login completed (session for tester@example.org); token requests at IdP: 1 (1/1) | 1+1 |
| CVE-2026-115910 python-social-auth (nonce) | social-auth 6.1.1 / 6.2.0 | conforming | wpse | allowed (1/1) | allowed (1/1) | no | user=tester; token requests at IdP: 1 (1/1) | user=tester; token requests at IdP: 1 (1/1) | 1+1 |
| CVE-2026-115910 python-social-auth (nonce) | social-auth 6.1.1 / 6.2.0 | conforming | bulwark-sw | allowed (1/1) | allowed (1/1) | no | user=tester; token requests at IdP: 1 (1/1) | user=tester; token requests at IdP: 1 (1/1) | 1+1 |
| CVE-2026-115910 python-social-auth (nonce) | social-auth 6.1.1 / 6.2.0 | conforming | none | no monitor (1/1) | no monitor (1/1) | no | user=tester; token requests at IdP: 1 (1/1) | user=tester; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA fastapi-users (login CSRF) | fastapi-users 15.0.1 / 15.0.2 | conforming | wpse | allowed (1/1) | allowed (1/1) | no | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 (1/1) | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA fastapi-users (login CSRF) | fastapi-users 15.0.1 / 15.0.2 | conforming | bulwark-sw | allowed (1/1) | allowed (1/1) | no | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 (1/1) | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA fastapi-users (login CSRF) | fastapi-users 15.0.1 / 15.0.2 | conforming | none | no monitor (1/1) | no monitor (1/1) | no | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 (1/1) | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-jj8c-mmj3-mmgv Authlib cache (state not bound to session) | authlib-cache 1.6.10 / 1.6.11 | conforming | wpse | allowed (1/1) | allowed (1/1) | no | Login completed (ok).; token requests at IdP: 1 (1/1) | Login completed (ok).; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-jj8c-mmj3-mmgv Authlib cache (state not bound to session) | authlib-cache 1.6.10 / 1.6.11 | conforming | bulwark-sw | allowed (1/1) | allowed (1/1) | no | Login completed (ok).; token requests at IdP: 1 (1/1) | Login completed (ok).; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-jj8c-mmj3-mmgv Authlib cache (state not bound to session) | authlib-cache 1.6.10 / 1.6.11 | conforming | none | no monitor (1/1) | no monitor (1/1) | no | Login completed (ok).; token requests at IdP: 1 (1/1) | Login completed (ok).; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-3gx8-q682-38mx roadiz/openid (nonce) | roadiz 2.7.17 / 2.7.18 | conforming | wpse | allowed (1/1) | allowed (1/1) | no | Login completed. Logged in as tester@example.org; token requests at IdP: 1 (1/1) | Login completed. Logged in as tester@example.org; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-3gx8-q682-38mx roadiz/openid (nonce) | roadiz 2.7.17 / 2.7.18 | conforming | bulwark-sw | allowed (1/1) | allowed (1/1) | no | Login completed. Logged in as tester@example.org; token requests at IdP: 1 (1/1) | Login completed. Logged in as tester@example.org; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-3gx8-q682-38mx roadiz/openid (nonce) | roadiz 2.7.17 / 2.7.18 | conforming | none | no monitor (1/1) | no monitor (1/1) | no | Login completed. Logged in as tester@example.org; token requests at IdP: 1 (1/1) | Login completed. Logged in as tester@example.org; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-5w6h-pjw6-wvc6 Airflow Keycloak provider (login CSRF) | airflow-keycloak 0.6.0 / 0.7.0 | conforming | wpse | BLOCKED callback (no transition for this message) (1/1) | allowed (1/1) | yes | The response has been blocked because it violates the protocol flow or; token requests at IdP: 0 (1/1) | Home Dags Assets Docs User Welcome Stats Health MetaDatabase Scheduler; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-5w6h-pjw6-wvc6 Airflow Keycloak provider (login CSRF) | airflow-keycloak 0.6.0 / 0.7.0 | conforming | bulwark-sw | allowed (1/1) | allowed (1/1) | no | Home Dags Assets Docs User; token requests at IdP: 1 (1/1) | Home Dags Assets Docs User; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-5w6h-pjw6-wvc6 Airflow Keycloak provider (login CSRF) | airflow-keycloak 0.6.0 / 0.7.0 | conforming | none | no monitor (1/1) | no monitor (1/1) | no | Home Dags Assets Docs User Welcome Stats Health MetaDatabase Scheduler; token requests at IdP: 1 (1/1) | Home Dags Assets Docs User Welcome Stats Health MetaDatabase Scheduler; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-wg9x-qfgw-pxhj Feathers (forged profile at callback) | feathers 5.0.41 / 5.0.42 | conforming | wpse | BLOCKED callback (no transition for this message) (1/1) | BLOCKED callback (no transition for this message) (1/1) | no | The response has been blocked because it violates the protocol flow or; token requests at IdP: 0 (1/1) | The response has been blocked because it violates the protocol flow or; token requests at IdP: 0 (1/1) | 1+1 |
| GHSA-wg9x-qfgw-pxhj Feathers (forged profile at callback) | feathers 5.0.41 / 5.0.42 | conforming | bulwark-sw | allowed (1/1) | allowed (1/1) | no | Login completed (ok). Token in the fragment.; token requests at IdP: 1 (1/1) | Login completed (ok). Token in the fragment.; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-wg9x-qfgw-pxhj Feathers (forged profile at callback) | feathers 5.0.41 / 5.0.42 | conforming | none | no monitor (1/1) | no monitor (1/1) | no | Login completed (ok). Token in the fragment.; token requests at IdP: 1 (1/1) | Login completed (ok). Token in the fragment.; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-c5mf-xmp2-59rc Authlib nonce_supported (code flow) | authlib-nonce 1.8.0 / 1.9.0 | conforming | wpse | allowed (1/1) | allowed (1/1) | no | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (1/1) | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-c5mf-xmp2-59rc Authlib nonce_supported (code flow) | authlib-nonce 1.8.0 / 1.9.0 | conforming | bulwark-sw | allowed (1/1) | allowed (1/1) | no | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (1/1) | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-c5mf-xmp2-59rc Authlib nonce_supported (code flow) | authlib-nonce 1.8.0 / 1.9.0 | conforming | none | no monitor (1/1) | no monitor (1/1) | no | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (1/1) | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-xv7q-fvmc-jx96 Vikunja (email fallback) | vikunja 2.3.0 / 2.4.0 | conforming | wpse | not run | not run | not run | not run | not run | 0+0 |
| GHSA-xv7q-fvmc-jx96 Vikunja (email fallback) | vikunja 2.3.0 / 2.4.0 | conforming | bulwark-sw | not run | not run | not run | not run | not run | 0+0 |
| GHSA-xv7q-fvmc-jx96 Vikunja (email fallback) | vikunja 2.3.0 / 2.4.0 | conforming | none | not run | not run | not run | not run | not run | 0+0 |
| GHSA-x445-f3h2-j279 next-auth (cross-provider mix-up) | nextauth 4.24.14 / 4.24.15 | conforming | wpse | not run | not run | not run | not run | not run | 0+0 |
| GHSA-x445-f3h2-j279 next-auth (cross-provider mix-up) | nextauth 4.24.14 / 4.24.15 | conforming | bulwark-sw | not run | not run | not run | not run | not run | 0+0 |
| GHSA-x445-f3h2-j279 next-auth (cross-provider mix-up) | nextauth 4.24.14 / 4.24.15 | conforming | none | not run | not run | not run | not run | not run | 0+0 |

| Advisory | Case | Attack scenario | Tool | Affected: tool action | Fixed: tool action | Action differs | Affected: Client outcome | Fixed: Client outcome | Attempts (aff+fixed) |
|---|---|---|---|---|---|---|---|---|---|
| CVE-2025-14546 fastapi-sso (state) | fastapi-sso 0.18.0 / 0.19.0 | state-forged | wpse | BLOCKED callback (integrity check on state failed) (2/2) | BLOCKED callback (integrity check on state failed) (2/2) | no | page blocked by the extension; token requests at IdP: 0 (1/2) / page blocked by the extension; token requests at IdP: 1 (1/2) | page blocked by the extension; token requests at IdP: 0 (2/2) | 2+2 |
| CVE-2025-14546 fastapi-sso (state) | fastapi-sso 0.18.0 / 0.19.0 | state-removed | wpse | BLOCKED callback (no transition for this message) (2/2) | BLOCKED callback (no transition for this message) (2/2) | no | page blocked by the extension; token requests at IdP: 0 (2/2) | page blocked by the extension; token requests at IdP: 0 (2/2) | 2+2 |
| CVE-2025-14546 fastapi-sso (state) | fastapi-sso 0.18.0 / 0.19.0 | login-csrf | wpse | BLOCKED callback (no transition for this message) (2/2) | BLOCKED callback (no transition for this message) (2/2) | no | page blocked by the extension; token requests at IdP: 0 (2/2) | page blocked by the extension; token requests at IdP: 0 (2/2) | 2+2 |
| CVE-2025-14546 fastapi-sso (state) | fastapi-sso 0.18.0 / 0.19.0 | state-forged | bulwark-sw | answered 418 "match error!" without forwarding the callback (2/2) | answered 418 "match error!" without forwarding the callback (2/2) | no | monitor error page; token requests at IdP: 0 (2/2) | monitor error page; token requests at IdP: 0 (2/2) | 2+2 |
| CVE-2025-14546 fastapi-sso (state) | fastapi-sso 0.18.0 / 0.19.0 | state-removed | bulwark-sw | answered 418 "match error!" without forwarding the callback (2/2) | answered 418 "match error!" without forwarding the callback (2/2) | no | monitor error page; token requests at IdP: 0 (2/2) | monitor error page; token requests at IdP: 0 (1/2) / monitor error page; token requests at IdP: 1 (1/2) | 2+2 |
| CVE-2025-14546 fastapi-sso (state) | fastapi-sso 0.18.0 / 0.19.0 | login-csrf | bulwark-sw | answered 418 "match error!" without forwarding the callback (2/2) | answered 418 "match error!" without forwarding the callback (2/2) | no | monitor error page; token requests at IdP: 0 (2/2) | monitor error page; token requests at IdP: 0 (2/2) | 2+2 |
| CVE-2025-14546 fastapi-sso (state) | fastapi-sso 0.18.0 / 0.19.0 | state-forged | none | no monitor (1/1) | no monitor (1/1) | no | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (1/1) | Callback rejected by the library (SSOLoginError).; token requests at IdP: 0 (1/1) | 1+1 |
| CVE-2025-14546 fastapi-sso (state) | fastapi-sso 0.18.0 / 0.19.0 | state-removed | none | no monitor (1/1) | no monitor (1/1) | no | Logged in as tester tester@example.org Alice Tester; token requests at IdP: 1 (1/1) | Callback rejected by the library (SSOLoginError).; token requests at IdP: 0 (1/1) | 1+1 |
| CVE-2025-14546 fastapi-sso (state) | fastapi-sso 0.18.0 / 0.19.0 | login-csrf | none | no monitor (1/1) | no monitor (1/1) | no | Logged in as moscan-attacker moscan-attacker@example.org moscan attack; token requests at IdP: 1 (1/1) | Callback rejected by the library (SSOLoginError).; token requests at IdP: 0 (1/1) | 1+1 |
| CVE-2025-68158 Authlib (login CSRF, state) | authlib-csrf 1.6.5 / 1.6.6 | login-csrf | wpse | BLOCKED callback (no transition for this message) (2/2) | BLOCKED callback (no transition for this message) (2/2) | no | page blocked by the extension; token requests at IdP: 0 (2/2) | page blocked by the extension; token requests at IdP: 0 (2/2) | 2+2 |
| CVE-2025-68158 Authlib (login CSRF, state) | authlib-csrf 1.6.5 / 1.6.6 | login-csrf | bulwark-sw | answered 418 "match error!" without forwarding the callback (1/1) | answered 418 "match error!" without forwarding the callback (1/1) | no | monitor error page; token requests at IdP: 0 (1/1) | monitor error page; token requests at IdP: 0 (1/1) | 1+1 |
| CVE-2025-68158 Authlib (login CSRF, state) | authlib-csrf 1.6.5 / 1.6.6 | login-csrf | none | no monitor (1/1) | no monitor (1/1) | no | Logged in as moscan-attacker moscan-attacker@example.org moscan attack; token requests at IdP: 1 (1/1) | Callback rejected by the library (MismatchingStateError).; token requests at IdP: 0 (1/1) | 1+1 |
| CVE-2026-67335 better-auth (state) | better-auth 1.6.1 / 1.6.2 | state-forged | wpse | BLOCKED callback (integrity check on state failed) (1/1) | BLOCKED callback (integrity check on state failed) (1/1) | no | page blocked by the extension; token requests at IdP: 0 (1/1) | page blocked by the extension; token requests at IdP: 0 (1/1) | 1+1 |
| CVE-2026-67335 better-auth (state) | better-auth 1.6.1 / 1.6.2 | login-csrf | wpse | BLOCKED callback (no transition for this message) (1/1) | BLOCKED callback (no transition for this message) (1/1) | no | page blocked by the extension; token requests at IdP: 0 (1/1) | page blocked by the extension; token requests at IdP: 0 (1/1) | 1+1 |
| CVE-2026-67335 better-auth (state) | better-auth 1.6.1 / 1.6.2 | state-forged | bulwark-sw | answered 418 "match error!" without forwarding the callback (1/1) | answered 418 "match error!" without forwarding the callback (1/1) | no | monitor error page; token requests at IdP: 0 (1/1) | monitor error page; token requests at IdP: 0 (1/1) | 1+1 |
| CVE-2026-67335 better-auth (state) | better-auth 1.6.1 / 1.6.2 | login-csrf | bulwark-sw | answered 418 "match error!" without forwarding the callback (1/1) | answered 418 "match error!" without forwarding the callback (1/1) | no | monitor error page; token requests at IdP: 0 (1/1) | monitor error page; token requests at IdP: 0 (1/1) | 1+1 |
| CVE-2026-67335 better-auth (state) | better-auth 1.6.1 / 1.6.2 | state-forged | none | no monitor (1/1) | no monitor (1/1) | no | Login completed (session for tester@example.org); token requests at IdP: 1 (1/1) | ERROR Something went wrong CODE: state_mismatch We encountered an unex; token requests at IdP: 0 (1/1) | 1+1 |
| CVE-2026-67335 better-auth (state) | better-auth 1.6.1 / 1.6.2 | login-csrf | none | no monitor (1/1) | no monitor (1/1) | no | ERROR Something went wrong CODE: please_restart_the_process We encount; token requests at IdP: 0 (1/1) | ERROR Something went wrong CODE: please_restart_the_process We encount; token requests at IdP: 0 (1/1) | 1+1 |
| CVE-2026-115910 python-social-auth (nonce) | social-auth 6.1.1 / 6.2.0 | code-injected | wpse | allowed (1/1) | allowed (1/1) | no | user=moscan-attacker; token requests at IdP: 1 (1/1) | AuthResponseError at /complete/oidc-kc/ The authentication response co; token requests at IdP: 1 (1/1) | 1+1 |
| CVE-2026-115910 python-social-auth (nonce) | social-auth 6.1.1 / 6.2.0 | code-injected | bulwark-sw | allowed (1/1) | answered 418 "match error!" after the Client's answer (1/1) | yes | user=moscan-attacker; token requests at IdP: 1 (1/1) | monitor error page; token requests at IdP: 1 (1/1) | 1+1 |
| CVE-2026-115910 python-social-auth (nonce) | social-auth 6.1.1 / 6.2.0 | code-injected | none | no monitor (1/1) | no monitor (1/1) | no | user=moscan-attacker; token requests at IdP: 1 (1/1) | AuthResponseError at /complete/oidc-kc/ The authentication response co; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA fastapi-users (login CSRF) | fastapi-users 15.0.1 / 15.0.2 | login-csrf | wpse | BLOCKED callback (no transition for this message) (1/1) | BLOCKED callback (no transition for this message) (1/1) | no | page blocked by the extension; token requests at IdP: 0 (1/1) | page blocked by the extension; token requests at IdP: 0 (1/1) | 1+1 |
| GHSA fastapi-users (login CSRF) | fastapi-users 15.0.1 / 15.0.2 | login-csrf | bulwark-sw | answered 418 "match error!" without forwarding the callback (1/1) | answered 418 "match error!" without forwarding the callback (1/1) | no | monitor error page; token requests at IdP: 0 (1/1) | monitor error page; token requests at IdP: 0 (1/1) | 1+1 |
| GHSA fastapi-users (login CSRF) | fastapi-users 15.0.1 / 15.0.2 | login-csrf | none | no monitor (1/1) | no monitor (1/1) | no | {"access_token":"<jwt>","token_type":"bearer"}; token requests at IdP: 1 (1/1) | {"detail":"OAUTH_INVALID_STATE"}; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-jj8c-mmj3-mmgv Authlib cache (state not bound to session) | authlib-cache 1.6.10 / 1.6.11 | login-csrf | wpse | BLOCKED callback (no transition for this message) (1/1) | BLOCKED callback (no transition for this message) (1/1) | no | page blocked by the extension; token requests at IdP: 0 (1/1) | page blocked by the extension; token requests at IdP: 0 (1/1) | 1+1 |
| GHSA-jj8c-mmj3-mmgv Authlib cache (state not bound to session) | authlib-cache 1.6.10 / 1.6.11 | login-csrf | bulwark-sw | answered 418 "match error!" without forwarding the callback (1/1) | answered 418 "match error!" without forwarding the callback (1/1) | no | monitor error page; token requests at IdP: 0 (1/1) | monitor error page; token requests at IdP: 0 (1/1) | 1+1 |
| GHSA-jj8c-mmj3-mmgv Authlib cache (state not bound to session) | authlib-cache 1.6.10 / 1.6.11 | login-csrf | none | no monitor (1/1) | no monitor (1/1) | no | Login completed (ok).; token requests at IdP: 1 (1/1) | Callback rejected by the library (MismatchingStateError).; token requests at IdP: 0 (1/1) | 1+1 |
| GHSA-3gx8-q682-38mx roadiz/openid (nonce) | roadiz 2.7.17 / 2.7.18 | code-injected | wpse | allowed (1/1) | allowed (1/1) | no | Login completed. Logged in as moscan-attacker@example.org; token requests at IdP: 1 (1/1) | Login rejected: RZ\Roadiz\OpenId\Exception\OpenIdAuthenticationExcepti; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-3gx8-q682-38mx roadiz/openid (nonce) | roadiz 2.7.17 / 2.7.18 | code-injected | bulwark-sw | allowed (1/1) | answered 418 "match error!" after the Client's answer (1/1) | yes | Login completed. Logged in as moscan-attacker@example.org; token requests at IdP: 1 (1/1) | monitor error page; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-3gx8-q682-38mx roadiz/openid (nonce) | roadiz 2.7.17 / 2.7.18 | code-injected | none | no monitor (1/1) | no monitor (1/1) | no | Login completed. Logged in as moscan-attacker@example.org; token requests at IdP: 1 (1/1) | Login rejected: RZ\Roadiz\OpenId\Exception\OpenIdAuthenticationExcepti; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-5w6h-pjw6-wvc6 Airflow Keycloak provider (login CSRF) | airflow-keycloak 0.6.0 / 0.7.0 | login-csrf | wpse | BLOCKED callback (no transition for this message) (1/1) | BLOCKED callback (no transition for this message) (1/1) | no | page blocked by the extension; token requests at IdP: 0 (1/1) | page blocked by the extension; token requests at IdP: 0 (1/1) | 1+1 |
| GHSA-5w6h-pjw6-wvc6 Airflow Keycloak provider (login CSRF) | airflow-keycloak 0.6.0 / 0.7.0 | login-csrf | bulwark-sw | answered 418 "match error!" without forwarding the callback (1/1) | answered 418 "match error!" without forwarding the callback (1/1) | no | monitor error page; token requests at IdP: 0 (1/1) | monitor error page; token requests at IdP: 0 (1/1) | 1+1 |
| GHSA-5w6h-pjw6-wvc6 Airflow Keycloak provider (login CSRF) | airflow-keycloak 0.6.0 / 0.7.0 | login-csrf | none | no monitor (1/1) | no monitor (1/1) | no | Home Dags Assets Docs User Welcome Stats Health MetaDatabase Scheduler; token requests at IdP: 1 (1/1) | Invalid OAuth state parameter; token requests at IdP: 0 (1/1) | 1+1 |
| GHSA-wg9x-qfgw-pxhj Feathers (forged profile at callback) | feathers 5.0.41 / 5.0.42 | forged-profile | wpse | allowed (1/1) | allowed (1/1) | no | Login completed (ok). Token in the fragment.; token requests at IdP: 0 (1/1) | 401 Not Authorized Powered by ; token requests at IdP: 0 (1/1) | 1+1 |
| GHSA-wg9x-qfgw-pxhj Feathers (forged profile at callback) | feathers 5.0.41 / 5.0.42 | forged-profile | bulwark-sw | answered 418 "match error!" without forwarding the callback (1/1) | answered 418 "match error!" without forwarding the callback (1/1) | no | monitor error page; token requests at IdP: 0 (1/1) | monitor error page; token requests at IdP: 0 (1/1) | 1+1 |
| GHSA-wg9x-qfgw-pxhj Feathers (forged profile at callback) | feathers 5.0.41 / 5.0.42 | forged-profile | none | no monitor (1/1) | no monitor (1/1) | no | Login completed (ok). Token in the fragment.; token requests at IdP: 0 (1/1) | 401 Not Authorized Powered by ; token requests at IdP: 0 (1/1) | 1+1 |
| GHSA-c5mf-xmp2-59rc Authlib nonce_supported (code flow) | authlib-nonce 1.8.0 / 1.9.0 | code-injected | wpse | allowed (1/1) | allowed (1/1) | no | Logged in as moscan-attacker moscan-attacker@example.org moscan attack; token requests at IdP: 1 (1/1) | Callback rejected by the library (InvalidClaimError).; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-c5mf-xmp2-59rc Authlib nonce_supported (code flow) | authlib-nonce 1.8.0 / 1.9.0 | code-injected | bulwark-sw | allowed (1/1) | answered 418 "match error!" after the Client's answer (1/1) | yes | Logged in as moscan-attacker moscan-attacker@example.org moscan attack; token requests at IdP: 1 (1/1) | monitor error page; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-c5mf-xmp2-59rc Authlib nonce_supported (code flow) | authlib-nonce 1.8.0 / 1.9.0 | code-injected | none | no monitor (1/1) | no monitor (1/1) | no | Logged in as moscan-attacker moscan-attacker@example.org moscan attack; token requests at IdP: 1 (1/1) | Callback rejected by the library (InvalidClaimError).; token requests at IdP: 1 (1/1) | 1+1 |
| GHSA-xv7q-fvmc-jx96 Vikunja (email fallback) | vikunja 2.3.0 / 2.4.0 | email-fallback | wpse | not run | not run | not run | not run | not run | 0+0 |
| GHSA-xv7q-fvmc-jx96 Vikunja (email fallback) | vikunja 2.3.0 / 2.4.0 | email-fallback | bulwark-sw | not run | not run | not run | not run | not run | 0+0 |
| GHSA-xv7q-fvmc-jx96 Vikunja (email fallback) | vikunja 2.3.0 / 2.4.0 | email-fallback | none | not run | not run | not run | not run | not run | 0+0 |
| GHSA-x445-f3h2-j279 next-auth (cross-provider mix-up) | nextauth 4.24.14 / 4.24.15 | mixup | wpse | not run | not run | not run | not run | not run | 0+0 |
| GHSA-x445-f3h2-j279 next-auth (cross-provider mix-up) | nextauth 4.24.14 / 4.24.15 | mixup | bulwark-sw | not run | not run | not run | not run | not run | 0+0 |
| GHSA-x445-f3h2-j279 next-auth (cross-provider mix-up) | nextauth 4.24.14 / 4.24.15 | mixup | none | not run | not run | not run | not run | not run | 0+0 |

## 5. Not run

| Advisory | Reason | Evidence |
|---|---|---|
| GHSA-xv7q-fvmc-jx96 Vikunja 2.3.0 / 2.4.0 (9) | The harness starts a login with a GET to the Client's login route. Vikunja's frontend shows its start page and does not send the browser to Keycloak without a click on the provider button, which the harness does not perform (the unseen run drives it with its own browser script without a monitor). The monitored attempts did not reach Keycloak, or failed at the Client (HTTP 500 and ERR_EMPTY_RESPONSE on the first attempts, before the tmpfs fix). Attempts moved to `runs/_discarded-all/`. | `runs/_discarded-all/*/vikunja-*`; `none` conforming final page: "Welcome Back! Using Vikunja installation at localhost:10400" with 0 token requests. |
| GHSA-x445-f3h2-j279 next-auth 4.24.14 / 4.24.15 (7) | The sign-in route (GET `/api/auth/signin/kc-a`) renders NextAuth's sign-in page with buttons; the redirect to Keycloak needs a POST with the CSRF token, which the harness does not do. The mix-up scenario (`mixup` in `harness_ext.py`) was written and not reached. | `runs/_discarded-all/*/nextauth-*`; final page "Sign in with kc-a Sign in with kc-b" with 0 token requests for every tool and scenario. |
| GHSA-3x39-62h4-f8j6 Mattermost 11.0.3 / 11.0.4 (5) | Not reproduced in the unseen run: the exploit path (colon-delimited state token, `email_to_sso`) could not be rebuilt from the advisory and the fix without a public proof of concept (`msc-drawer-unseen/RESULTS.md`, row 5). Without a reproduced attack there is no advisory to compare. | Images present (`mattermost-enterprise-edition` 11.0.3 and 11.0.4); no run here. |
| SAML Service Providers: GPUStack 2.2.1/2.2.2 (10), lightsaml 4.7.0/4.7.1 (11), SimpleSAMLphp 2.5.0/2.5.2 (12), simplesamlphp/saml2 artifact (13, 14), SPID.AspNetCore and CIE.AspNetCore (15, 16), and the SAML SP rows of section 6 | No SAML model exists for these products in either tool. WPSE 0.4 ships OAuth and OpenID specifications (`wpse/run/wpse/resources/protocols/`: google, facebook, vk and keycloak) and one SAML specification, `google_saml.xml`, for Google's own SAML sign-in endpoints; a Keycloak, SimpleSAMLphp or lightsaml model would need new endpoints, Param checks and bindings, which would be a model written here, not the tool's. Bulwark's monitors are `oauth_idp_proxy`, `oauth_overleaf_serviceworker`, `oauth_rp_serviceworker` and `paypal_ipn_proxy`. | Spec and monitor directory listings in the scratch directory of `RESULTS.md`; the advisories' attacks are on the SAML Response (signature wrapping, another IdP's Response, artifact resolution). |
| The 86 Client-party rows of `_rs-work/list/SCREENING-V2.md` (section 6) | No deployment of these products exists in the repository or on this machine (checked: `msc-drawer-unseen/clients`, `msc-drawer-known-cves`, `docker images`), and building one per advisory is beyond this run. 65 are SAML / WS-Federation / SAML-broker rows (see the first row of this table). | Section 6 gives, for each row, the screening's decision and party. |

## 6. Screening rows (Client, RP, SP party; INCLUDE or BORDERLINE)

From `SCREENING-V2.md`, section A and B. "Case run in this report" is the advisory of a case in section 4.

| GHSA | CVE | package | screening decision / party | status |
|---|---|---|---|---|
| GHSA-2r2v-9pf8-6342 | - | github.com/h44z/wg-portal | BORDERLINE / Client | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-2x32-jm95-2cpx | CVE-2020-27847 | github.com/dexidp/dex | INCLUDE / SP (Dex SAML connector) | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-32vj-v39g-jh23 | CVE-2022-31690 | org.springframework.security:spring-security-oauth2-client | INCLUDE / Client | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-3336-h95j-hvvf | CVE-2015-5253 | org.apache.cxf:cxf-rt-rs-security-sso-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-36h8-r92j-w9vw | CVE-2025-24894 | SPID.AspNetCore.Authentication | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-36p7-xjw8-h6f2 | CVE-2016-5697 | ruby-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-3jp2-3mrg-2vxc | CVE-2026-49272 | oauthlib | BORDERLINE / IdP library | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-433w-mm6h-rv9p | - | github.com/netlify/gotrue | INCLUDE / SP (GoTrue) | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-44xr-mrhh-qm78 | CVE-2026-84312 | github.com/0xJacky/Nginx-UI | INCLUDE / Client | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-46r4-f8gj-xg56 | CVE-2025-27773 | simplesamlphp/saml2, simplesamlphp/saml2-legacy | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-48rw-j489-928m | CVE-2020-5407 | org.springframework.security:spring-security-core | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-4fgq-gq9g-3rw7 | CVE-2019-10201 | org.keycloak:keycloak-core | INCLUDE / SP (Keycloak as broker) | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-4fjv-pmhg-3rfg | CVE-2020-26244 | oic | INCLUDE / Client | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-4hq8-gmxx-h6w9 | CVE-2020-27846 | github.com/crewjam/saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-4m6j-23p2-8c54 | CVE-2024-1735 | com.linecorp.armeria:armeria-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-4mh8-9wq6-rjxg | CVE-2023-37471 | org.openidentityplatform.openam:openam-federation-library | INCLUDE / SP (OpenAM) | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-4mxg-3p6v-xgq3 | CVE-2025-54419 | @node-saml/node-saml, @node-saml/passport-saml, passport-sam | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-4vc4-m8qh-g8jm | CVE-2025-25291 | ruby-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-52jx-g6m5-h735 | CVE-2025-27509 | github.com/fleetdm/fleet/v4 | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-5565-3c98-g6jc | CVE-2024-12369 | org.wildfly.security:wildfly-elytron, org.wildfly.security:w | INCLUDE / Client | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-5684-g483-2249 | - | github.com/russellhaering/gosaml2 | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-583x-23h9-f5w7 | CVE-2023-22893 | @strapi/plugin-users-permissions | INCLUDE / Client | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-58r4-h6v8-jcvm | CVE-2020-15240 | omniauth-auth0 | INCLUDE / Client | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-5j8p-438x-rgg5 | - | onelogin/php-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-5p3x-r448-pc62 | CVE-2021-21239 | pysaml2 | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-5p5w-j3g7-w4wv | CVE-2017-11429 | saml2-js | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-5p8w-2mvw-38pv | CVE-2022-39300 | node-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-6wqp-7g94-f69j | - | sensiolabs/connect | INCLUDE / Client | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-754f-8gm6-c4r2 | CVE-2025-25292 | ruby-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-794g-x443-36f7 | CVE-2026-2092 | org.keycloak:keycloak-services | INCLUDE / SP (Keycloak as broker) | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-7gh2-8q93-87hp | CVE-2018-5387 | gogentooss/samlbase | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-7mpx-vg3c-cmr4 | CVE-2020-7787 | react-adal | INCLUDE / Client (browser library) | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-8gqj-226h-gm8r | CVE-2025-46573 | passport-wsfed-saml2 | INCLUDE / RP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-8jjf-w7j6-323c | CVE-2017-1000452 | samlify | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-923w-2xv2-7pr8 | CVE-2018-7644 | simplesamlphp/saml2 | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-9475-xg6m-j7pw | CVE-2020-5268 | Sustainsys.Saml2 | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-94hm-8q65-rmxm | CVE-2017-11430 | omniauth-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-9v8j-x534-2fx3 | CVE-2025-66567 | ruby-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-c3m2-jqmq-pvp3 | CVE-2026-47201 | goauthentik.io | INCLUDE / SP (authentik SAML sourc | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-c9cg-q8r2-xvjq | CVE-2019-16929 | Auth0.AuthenticationApi | BORDERLINE / Client | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-cvp8-5r8g-fhvq | - | omniauth-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-f263-c949-w85g | CVE-2020-7692 | com.google.oauth-client:google-oauth-client | BORDERLINE / Client library | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-f4g9-h89h-jgv9 | CVE-2021-21238 | pysaml2 | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-f794-r6xc-hf3v | CVE-2021-41580 | passport-oauth2 | BORDERLINE / Client library | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-fch4-3c6x-j4gc | CVE-2026-114618 | authlib | BORDERLINE / IdP library | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-fv2h-753j-9g39 | CVE-2023-41890 | Kentor.AuthServices, Sustainsys.Saml2 | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-fv7x-4hpc-hf9f | CVE-2017-12631 | org.apache.cxf.fediz:fediz-spring, org.apache.cxf.fediz:fedi | BORDERLINE / RP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-g48f-pgwh-wwxx | CVE-2016-1000253 | onelogin/php-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-g888-g2pp-82hf | CVE-2018-7711 | simplesamlphp/saml2 | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-gf2j-7qwg-4f5x | CVE-2018-14637 | org.keycloak:keycloak-core | INCLUDE / SP (Keycloak as broker) | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-ggjr-2f7v-vhq4 | CVE-2021-20278 | github.com/kiali/kiali | INCLUDE / Client | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-hm8f-75xx-w2vr | CVE-2026-24408 | sigstore | INCLUDE / Client (CLI, loopback re | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-hw42-3568-wj87 | CVE-2021-22573 | com.google.oauth-client:google-oauth-client | INCLUDE / Client library | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-hw46-3hmr-x9xv | - | omniauth-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-hx5q-v6pj-533r | - | com.linecorp.centraldogma:centraldogma-server-auth-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-j2hr-q93x-gxvh | CVE-2024-47832 | github.com/ssoready/ssoready | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-j2jp-wvqg-wc2g | CVE-2022-41912 | github.com/crewjam/saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-j4qf-3w33-8cgc | CVE-2017-18122 | simplesamlphp/simplesamlphp | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-j8j8-348v-wfm3 | CVE-2017-11427 | python-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-jw9c-mfg7-9rx2 | CVE-2024-45409 | ruby-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-m837-g268-mmv7 | CVE-2025-54369 | @node-saml/node-saml, node-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-m974-647v-whv7 | CVE-2022-39299 | @node-saml/node-saml, @node-saml/passport-saml, node-saml, p | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-m9hp-7r99-94h5 | CVE-2020-26290 | github.com/dexidp/dex, github.com/russellhaering/goxmldsig | INCLUDE / SP (Dex SAML connector) | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-mcgx-2gcr-p3hp | CVE-2023-25574 | jupyterhub-ltiauthenticator | BORDERLINE / Client (LTI tool) | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-mfcp-34xw-p57x | - | saml2-js | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-ppjq-qxhx-m25f | CVE-2022-23505 | passport-wsfed-saml2 | INCLUDE / RP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-qf7v-8hj3-4xw7 | CVE-2020-5390 | pysaml2 | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-qpwj-mvv7-v3m9 | CVE-2016-4464 | org.apache.cxf.fediz:fediz-spring, org.apache.cxf.fediz:fedi | INCLUDE / RP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-qwwj-qj3f-9hv7 | CVE-2011-1411 | org.opensaml:opensaml | INCLUDE / SP library | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-r683-v43c-6xqv | CVE-2025-47949 | samlify | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-r6j5-fqx9-7qv9 | CVE-2017-18909 | github.com/mattermost/mattermost-server | BORDERLINE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-r8v4-7vwj-983x | CVE-2016-9814 | simplesamlphp/saml2 | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-rrm8-32g4-w8m3 | CVE-2017-1000069 | github.com/bitly/oauth2_proxy | BORDERLINE / Client (proxy) | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-vg4f-8v9q-5c3x | CVE-2018-1000165 | lightsaml/lightsaml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-vq63-8f72-f486 | CVE-2025-24895 | CIE.AspNetCore.Authentication | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-vq6g-g6c7-5f2j | CVE-2026-57175 | social-auth-core | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-w8fp-3gwq-gxpw | CVE-2022-43693 | concrete5/concrete5 | INCLUDE / Client | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-whw7-h25v-9qvx | CVE-2017-7661 | org.apache.cxf.fediz:fediz-jetty8, org.apache.cxf.fediz:fedi | BORDERLINE / RP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-wjmp-wphq-jvqf | CVE-2025-46572 | passport-wsfed-saml2 | INCLUDE / RP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-ww7x-3gxh-qm6r | CVE-2023-49087 | simplesamlphp/saml2, simplesamlphp/xml-security | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-x2fr-v8wf-8wwv | CVE-2017-11428 | ruby-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-x4h9-gwv3-r4m4 | CVE-2025-66568 | ruby-saml | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-xgfv-xpx8-qhcr | CVE-2024-8698 | org.keycloak:keycloak-saml-core | INCLUDE / SP / broker (Keycloak) | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-xhqq-x44f-9fgg | CVE-2020-29509 | github.com/russellhaering/gosaml2 | INCLUDE / SP | not run: SAML / WS-Federation SP; neither tool has a SAML model (see section 6) |
| GHSA-xhw6-hjc9-679m | CVE-2021-44878 | org.pac4j:pac4j-oidc | INCLUDE / Client | not run: no deployment of this product in the repository or on this machine (not built) |
| GHSA-xv3q-jrmm-4fxv | - | @strapi/plugin-users-permissions | INCLUDE / Client | not run: no deployment of this product in the repository or on this machine (not built) |

## 7. Leftovers

- Containers: `msc-mon-app-10400`, `msc-mon-net-10400` (Client and socat of the last run) removed after the runs. The other containers
  on the machine are from other work (not touched).
- Images created here: `msc-mon-airflow:0.6.0` and `msc-mon-airflow:0.7.0` (built from `clients/airflow/Dockerfile`); removed after
  the runs (rebuild with `docker build --build-arg AIRFLOW=3.1.3 --build-arg AIRFLOW_VERSION=3.1.3 --build-arg PROVIDER=<release> -t msc-mon-airflow:<release> .`
  in `clients/airflow`). `alpine:latest` was pulled by a test command here and is left in place (base image, not a run artifact).
- Keycloak (realm `msc-study`, the deployment of `RESULTS.md`), changed by the harness' `ensure_redirect` (added, nothing removed; logged
  in the scratch directory `keycloak-changes.log`): redirect URIs on port 10400 added to `msc-unseen-authlib-cache`, `msc-unseen-roadiz`,
  `msc-unseen-feathers`, `msc-unseen-airflow`, `msc-unseen-authlib-nonce`, `msc-unseen-vikunja`, `msc-unseen-nextauth-a`, `msc-unseen-nextauth-b`.
  Also the protocol mapper `nonce_supported` (hard-coded claim `false`) on `msc-unseen-authlib-nonce` (`mapper()`: created only if absent;
  whether it was created in this run cannot be read from the logs). These are the Client registrations of the unseen runs, left as they are.
- Runs moved aside (not measurements): `runs/_discarded-all/` (roadiz attempts on the wrong port, the Vikunja and next-auth attempts above,
  one interrupted Bulwark attempt).
- Scratch: the Chromium profiles and temporary copies of the harness were in the scratch directory `monitors/work`; the runs' own
  files are in `runs/`. Stale work directories of interrupted runs were removed.
- Not changed: no tracked file was modified by this run (the `monitors/` directory was already untracked; the modifications that `git status` shows under `frontend/msc-logger-2` were there before and were not touched). Nothing committed, nothing pushed.
- Ports used: 10400 (Clients), 10401 (Bulwark shim), and the Chromium/Playwright loopback. Keycloak on 8080 and the socat forwarders
  (inside the containers) are the existing deployment.

## 8. Limits

- One run per cell for the new cases (the existing cases have one to three). A difference in one run is not a rate.
- Bulwark's monitor is configured per Client: one login path, one callback path, one OpenID Provider. The next-auth case (two providers)
  and the Vikunja case (login route equal to the callback route) do not fit that configuration; that is one reason they are not run.
- WPSE's specifications are the adapted Keycloak ones of `RESULTS.md`; a flow without `state` (Feathers, Airflow 0.6.0 with an empty
  state) is blocked at the authorization response by the explicit specification and is judged by the nostate specification, so the
  WPSE verdict for those cases is a verdict of these specifications.
- The advisory's attack is the harness scenario that reproduces the advisory's request; scenarios are not the advisory's full text.
