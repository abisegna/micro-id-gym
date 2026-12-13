# SSO-Monitor on the affected and fixed release of Client cases (run 2026-12-12)

SSO-Monitor (Jannett et al., RUB-NDS, https://github.com/RUB-NDS/SSO-Monitor, MIT) was run, not only read.
Upstream commit: `57ae698fa4832fa94063f9f2f74e467aa5b8cd77` (2026-06-23, `UPSTREAM-COMMIT`).

**Result.** On 6 Client cases (12 releases, 14 runs, 50 analyser executions, all with exit code 0), no analyser of
SSO-Monitor gives a security-relevant result that differs between the affected and the fixed release: **0/6 detected**.
The tool did run on the local deployments: it found the login page, recognised the Keycloak button, matched the
authorization request and (login trace) logged in and matched the authorization response on every release where it
had a button to click. It has no analysis that sends a wrong, missing or foreign `state`/`nonce`/code to the Client,
so the flaws of these cases are outside what it measures. This is "ran and reports the same", not "could not run".

## What SSO-Monitor analyses (code read and executed)

The worker has four analysers (`worker/modules/analyzers/__init__.py`), all run here through upstream's own
`worker/cli.py`:

| Analyser | What it does | Output |
|---|---|---|
| `landscape_analysis` | resolves the domain, finds login page candidates (paths, crawling, metasearch, sitemap, homepage), looks for SSO buttons (keyword, logo), clicks them and matches the navigation against the IdP's `login_request_rule`; passive requests, `navigator.credentials`, LastPass icons, well-known metadata | login page candidates, recognised IdPs with the authorization request URL, screenshots, HAR |
| `login_trace_analysis` | clicks the recognised button, logs in at the IdP (auto-consent), records authorization request and response | request/response URL and method, frame type, screenshot, storage state, HAR |
| `wildcard_receiver_analysis` | for popup flows: reopens the popup from an attacker page and records postMessages (wildcard `targetOrigin`) | exploration stage, and exploitation stage only if a popup was opened |
| `privacy_analysis` | loads the login page without logging in and matches requests against the IdP's leak rules | login-attempt and token-exchange leaks |

No analyser changes or replays a protocol message towards the Client. In the whole repository `state` is used only
in `brain/blueprints/api/stats/bp_wra.py` (does a leaked postMessage contain the `state`/code/token), `nonce` and
PKCE nowhere.

## Adaptations (the same for every case and release)

1. **IdP rule and auto-consent for Keycloak** (`KEYCLOAK.diff`, 112 lines, two files; nothing else of the tool is
   changed). Upstream knows APPLE, FACEBOOK, GOOGLE, TWITTER_1.0, MICROSOFT, LINKEDIN, BAIDU, GITHUB, QQ, SINA_WEIBO,
   WECHAT (`worker/config/idp_rules.py`), and its login tracer raises `Login tracer does not support the idp` for
   anything but GOOGLE (`worker/modules/helper/auto_consent.py`).
   - `idp_rules.py`: entry `KEYCLOAK`: keyword `keycloak`; no logo templates (an empty directory is mounted at
     `config/idp_patterns/100x100/keycloak`); `login_request_rule` = host `localhost:8080`, path
     `/realms/<realm>/protocol/openid-connect/auth`, parameter `client_id`; `login_response_rule` = any URL with
     `code`, `access_token` or `id_token`; `login_response_originator_rule` = host `localhost:8080`; no passive and no
     leak rules; integration `CUSTOM`.
   - `auto_consent.py`: callback `auto_consent_keycloak` (fills `#username` and `#password` on Keycloak's login page
     and presses Enter), cookie URL `http://localhost:8080`. The password is not logged.
2. **Configuration.** Landscape: upstream's `worker/tests/landscape_analysis_default.json` with `KEYCLOAK` put in
   front of `idp_scope` (all 11 upstream IdPs stay in scope). The other three analysers: the browser configuration
   of upstream's `worker/tests/login_trace_analysis_google_custom.json`, `idp_name` KEYCLOAK, `idp_integration`,
   login page URL and button coordinates taken from the landscape result of the same run, the test user of the realm,
   empty cookie store.
3. **How it is run.** Only the worker image is built (`docker build worker/`, unmodified tree, 2.32 GB); the two
   adapted files are mounted over the originals. Each analyser runs in a new container with the options of
   upstream's `docker-compose.yml` (init, `ipc: host`, seccomp profile, tmpfs, `xvfb-run`). The rest of the compose
   stack (traefik, brain, RabbitMQ, MongoDB, MinIO, Redis, SearXNG, Jupyter) is not started: it queues tasks and
   stores and displays results, and the brain publishes host port 8080, which is Keycloak's here. Consequence: the
   METASEARCH login-page strategy gets no answer from SearXNG and adds no candidate (the same on every run).
4. **Network.** A socat container holds the network namespace of the worker and forwards its `localhost` ports
   (8080, the Client, the front site) to the host, so the browser sees the deployment's own URLs. No public name.
5. **Front site** (`front.py`), for the four library cases: the demo Clients have no login page (`GET /login` is
   already the redirect to Keycloak), so a two-page site is put in front: `/` links to `/login`, and `/login` has one
   link "Log in with Keycloak" to the Client's login endpoint. Same pages for both releases. Vikunja and Mattermost
   were analysed on their own pages; Mattermost also behind the front site (see below).
6. **Deployment.** The Clients are those of the existing harnesses (`known_cves_cases.py`, `fastapi_users_eval.py`,
   `mattermost_case.py`, `vikunja_eval.py`), started on ports 9250-9271 without the MSC Logger proxy, with their own
   Keycloak Client `msc-ssomon` (created for these runs, deleted afterwards). Keycloak 26.4.0 unchanged otherwise.

`ssomon_eval.py` runs one case; `compare.py` makes the redacted copy and `comparison.json`; `pairs.json` names the
runs compared.

## Results

"Result fields" = leaves of the analyser's `result.json` after normalisation (timings, random file names, values of
one-time parameters such as `state`, `code`, `nonce`, UUIDs). All counts are from `comparison.json`.

| Case | Releases (affected / fixed) | landscape (fields differing / compared) | login trace | wildcard receiver | privacy | Security-relevant difference | Detects |
|---|---|---|---|---|---|---|---|
| fastapi-sso, CVE-2025-14546 | 0.18.0 / 0.19.0 | 0 / 144 | 0 / 21 | 0 / 9 | 0 / 22 | none | no |
| Authlib, CVE-2025-68158 | 1.6.5 / 1.6.6 | 0 / 144 | 0 / 21 | 0 / 9 | 0 / 22 | none | no |
| better-auth (state in cookie), CVE-2026-67335 | 1.6.1 / 1.6.2 | 0 / 144 | 0 / 21 | 0 / 9 | 0 / 22 | none | no |
| fastapi-users, GHSA-5j53-63w8-8625 | 15.0.1 / 15.0.2 | 0 / 144 | 0 / 21 | 0 / 9 | 0 / 22 | none | no |
| Vikunja, GHSA-xv7q-fvmc-jx96 (own login page) | 2.3.0 / 2.4.0 | 24 / 118 | 0 / 21 | 0 / 9 | 0 / 22 | none: the 24 fields are the page's markup and the crawled link (2.4.0 has a "Skip to main content" link and other bundles) | no |
| Mattermost, CVE-2025-12419 (GHSA-3x39-62h4-f8j6), own pages | 11.0.3 / 11.0.4 | 23 / 148 | not run | not run | not run | none: no Keycloak button recognised on either release; the 23 fields are the order of the two login page candidates and the markup that follows from it | no (see note) |
| Mattermost, same releases, behind the front site | 11.0.3 / 11.0.4 | 0 / 144 | 0 / 21 | 0 / 9 | 0 / 22 | none | no |

Totals: 6 cases, 0 detected. 14 runs (12 releases, Mattermost twice), 50 analyser executions, 50 `result.json`,
exit code 0 in all 50. One attempt per run; none was repeated or discarded.

### Reported identically on both releases

- Landscape (front-site cases): domain reachable; 4 login page candidates (`/login` by PATHS, by CRAWLING anchor and
  by CRAWLING element, `/` by HOMEPAGE); 1 recognised IdP: KEYCLOAK, strategy KEYWORD (CSS locator, high validity,
  text "Log in with Keycloak", first click), frame TOPMOST, integration CUSTOM, with the authorization request
  (`response_type=code`, `client_id`, `redirect_uri`, `scope`, `state`; Authlib also `nonce`); no other IdP, no
  `navigator.credentials` call, no LastPass icon, none of the 15 metadata documents.
- Vikunja (own page): 2 candidates; KEYCLOAK recognised by keyword on Vikunja's login page ("LOG IN WITH KEYCLOAK").
- Login trace (12 runs): authorization request GET, authorization response GET to the redirect URI (with `state`,
  `session_state`, `iss`, `code`), frame TOPMOST, auto-consent log `match_login, fill_username, fill_password`,
  the Client's page after the login in the screenshot.
- Wildcard receiver: authorization request matched in the exploration stage; `popup_url` null (the Clients use a
  redirect, not a popup), so the exploitation stage, the only active part of the tool, is never entered.
- Privacy: page reloaded, no login-attempt leak, no token-exchange leak, nothing intercepted (there are no leak rules
  for Keycloak, and upstream has them only for Google).

### Differences in the recordings (not analyser results)

The HARs and the storage state that the tool stores do differ; the tool derives nothing from them:

- fastapi-sso: 0.19.0 sets the cookie `sso_state` at `/login` (HAR of landscape and login trace, storage state).
- fastapi-users: 15.0.2 sets `fastapiusersoauthcsrf` at `/login` (HAR, storage state); its `state` is 228 characters
  long instead of 151 (values are normalised in the comparison).
- Authlib: 1.6.6 sets the `session` cookie at `/login`, 1.6.5 only at the callback.
- better-auth: no difference at all (14 and 16 exchanges, identical).
- Vikunja, Mattermost: other names of the static bundles, the id of the new account.

These are the fixes seen from an honest login (a new cookie that binds the `state`). A reader who knows the advisory
can see them in the HAR; SSO-Monitor has no check on them and no verdict changes, so they are not counted.

### Note on Mattermost

On its own pages the landscape analysis ends without a recognised IdP on both releases. Cause, from the stored
output: every path answers 200 (single-page application), so the PATHS strategy is dropped ("paths strategy not
suitable"); the candidates are `/` and `/signup_user_complete`; in a new browser profile both show Mattermost's
"Where would you like to view this?" page (`/landing#/...`), which has no "Keycloak" button, and the button detection
starts a new profile for each IdP. The sign-up page with the button "Keycloak" is in a candidate screenshot (reached
after the crawler had clicked "View in Browser"). The three other analysers take the button's coordinates from the
landscape result and were therefore not run in these two runs: for them this is "not run", not "no difference".
Behind the front site (button linked to `/oauth/openid/login`) all four analysers ran on both releases and the
results are identical; the login reached the Mattermost web app.

## Limits

- One run per release. Identical results on both releases need no repetition to be read; the differences found are
  explained by the pages, not by chance (Mattermost's candidate order is the exception: it is an ordering effect).
- The SAML cases were not run: SSO-Monitor's rules and interceptor are for OAuth/OIDC parameters.
- The brain's statistics (`brain/blueprints/api/stats/`) were not run; they aggregate the same result documents.
- Remaining Client cases (roadiz, Airflow, Feathers, Auth.js, Authlib cache and nonce, python-social-auth) were not
  run. The same mechanism applies (the tool records an honest login and a button), but that is a prediction, not a
  measurement.

## Files

- `runs/<case>-<release>/attempt-1/<analyser>/`: `config.in.json` (given), `config.json` and `result.json` (written
  by the tool), screenshots, HARs, storage state, `worker.log`, `run.json` (exit code, seconds);
  `summary.json`, `client.out`, `front.out` per run.
- Redaction in this copy: the password and the client secret; cookie values; `Cookie`, `Set-Cookie`,
  `Authorization` headers; POST bodies; values of `code`, `state`, `nonce`, `session_state`, tokens and Keycloak's
  form parameters (length kept); JWTs; response bodies of Keycloak and of non-HTML/JSON resources (length kept).
  The comparison was made on the unredacted outputs.
- `comparison.json`: every differing field, HAR exchange and storage entry, per case and analyser.
