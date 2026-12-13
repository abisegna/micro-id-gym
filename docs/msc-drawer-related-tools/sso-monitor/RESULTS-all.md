# SSO-Monitor on further Client advisories (affected and fixed release), run 2026-12-13

Extension of `RESULTS.md` (same tool, same upstream commit `57ae698fa4832fa94063f9f2f74e467aa5b8cd77`, MIT). This file
covers six further Client pairs. Criterion, unchanged: an analyser of SSO-Monitor gives a security-relevant result that
differs between the affected and the fixed release. Same results on both is "does not detect"; "not run" is never
counted as "does not detect".

## Result

| Advisory | Product, affected / fixed | Analysers run (affected / fixed) | Result fields differing (landscape, login, wildcard, privacy) | Differs |
|---|---|---|---|---|
| GHSA-jj8c-mmj3-mmgv (Authlib state cache) | Authlib 1.6.10 / 1.6.11 | 4 / 4 | 0, 0, 0, 0 | no |
| GHSA-c5mf-xmp2-59rc (Authlib nonce) | Authlib 1.8.0 / 1.9.0 | 4 / 4 | 0, 0, 0, 0 | no |
| CVE-2026-115910 / GHSA-h2r5-x5m7-3935 (python-social-auth) | social-auth-core 6.1.1 / 6.2.0 | 4 / 4 | 0, 0, 0, 0 | no |
| GHSA-3gx8-q682-38mx (roadiz/openid) | roadiz 2.7.17 / 2.7.18 | 4 / 4 | 0, 0, 0, 0 | no |
| GHSA-wg9x-qfgw-pxhj (Feathers) | feathers 5.0.41 / 5.0.42 | 4 / 4 | 0, 0, 0, 0 | no |
| GHSA-x445-f3h2-j279 (next-auth / Auth.js) | next-auth 4.24.14 / 4.24.15 | 1 / 1 (landscape only) | 0 (both: no IdP recognised) | not run for login, wildcard, privacy |

Six pairs, five with all four analysers run and identical on both releases: 0/5 detected. The sixth (next-auth) is
"not run" for three of four analysers, so it is neither detected nor a "does not detect". Combined with `RESULTS.md`
(six pairs, 0 detected), 0 of the 11 pairs with all analysers run are detected by SSO-Monitor.

HAR recordings differ in the two Authlib pairs: the Keycloak static resource path (a per-build hash, `gph4y` vs
`ropfv`), and one extra `GET /login` redirect in the affected landscape run. These are recordings, not analyser
results; the criterion does not count them (same rule as `RESULTS.md`).

## Runs and attempts

- authlib-cache 1.6.10: attempts 1 and 2 are infrastructure failures (see Deployment). Attempt 3 is the valid run; it is
  the one in `pairs.json`. Attempts 1 and 2 are kept in `runs/` and not counted.
- All other pairs: attempt 1, one run per release.
- `comparison-all.json` lists every differing field and HAR exchange per analyser for the six new pairs.

## Deployment (new in this run; all test values from the conformance `.env`)

- Keycloak 26.4.0 in its own container on host port **10500**, realm `msc-study` imported from
  `msc-drawer-conformance-keycloak/realm/msc-study-realm.json`. The Keycloak of `msc-drawer-conformance-keycloak`
  on 8080 was not used.
- Front site (`front.py`, unchanged) on host port **10501**; Client's own port **5050** (as in the Clients' code and
  redirect URIs) published on host port **10520**. Inside the worker's network namespace, socat forwards the browser's
  `localhost:5050` and `localhost:10501`/`10500`.
- Dual-stack sidecar listeners (`TCP6-LISTEN ... ipv6only=0`). Chromium resolves `localhost` to `::1` first; the
  first version of the sidecar listened on IPv4 only and produced the attempt-1 failure below.
- Worker image: `ssomon-worker:57ae698`, built from the upstream clone at the pinned commit (unmodified tree), with
  `adapt-10500/` (`KEYCLOAK.diff` with the IdP port 10500 instead of 8080).
- Client deployments are those of the existing harnesses (`msc-drawer-unseen/clients/...`,
  `msc-drawer-known-cves/clients/social_auth_django`, release directories and virtualenvs unchanged). Client IDs and
  redirect URIs are the new per-case clients in Keycloak. `nonce_supported=false` mapper for the Authlib nonce case
  (as in `authlib_nonce_eval.py`).
- Driver: `ssomon_all.py`; comparison: `compare_all.py` (imports `compare.py` helpers, does not change them).

### Infrastructure failures (not counted)

- authlib-cache 1.6.10, attempts 1 and 2: the worker's sidecar listened on IPv4 only; Chromium's `localhost` resolved to
  `::1`, the redirect to `localhost:5050` was refused, and the Client log shows no `GET /login`. Attempt 1 was the
  first run; attempt 2 ran before the dual-stack fix (its Client log has no `GET /login`).
- An earlier driver launch was killed when the shell that started it returned (no output, no run directory). Relaunched
  as a background task.

## Not run, and why

Run for next-auth (GHSA-x445-f3h2-j279): the landscape analysis recognised no Keycloak button on either release.
Its front-site link goes to next-auth's `/api/auth/signin/kc-a` page, where the sign-in is a POST with a CSRF token
rather than a GET navigation to the IdP, so the KEYWORD button never led to the Keycloak login request. The login trace,
wildcard and privacy analysers take the button's coordinates from the landscape result and were not run. This is "not
run", not "does not detect". Not verified beyond the landscape log.

Not run, not attempted in this session (candidates of the population, scope or obstacle; obstacles not yet
measured for most):

| Advisory | Why not run |
|---|---|
| SAML Clients/SPs (authentik CVE-2026-94612, passport-wsfed, SimpleSAMLphp, lightsaml, GPUStack, Fleet, etc.) | out of scope: SSO-Monitor's rules and interceptor match OAuth/OIDC parameters only |
| Jenkins GitHub/Bitbucket/GitLab OAuth (CVE-2019-10315, CVE-2023-24428, CVE-2023-39153) | public-cloud-only IdP (GitHub, Bitbucket, GitLab.com) |
| omniauth-auth0, @strapi users-permissions, react-adal | public-cloud-only IdP (Auth0, AWS Cognito, Azure AD) |
| sigstore (GHSA-hm8f-75xx-w2vr) | CLI loopback flow, not a browser-side Client; default IdP is public |
| Airflow Keycloak provider (GHSA-5w6h-pjw6-wvc6) | image build from `msc-drawer-unseen/clients/airflow/Dockerfile`; not attempted |
| next-auth CVE-2023-27490 (4.20.0 / 4.20.1) | same sign-in POST flow as above, expected obstacle; not attempted |
| @fastify/oauth2 CVE-2023-31999 (7.1.1 / 7.2.0) | app and release directories exist; not attempted in this session |
| omniauth-oauth2 CVE-2012-6134 | old Ruby runtime, Ruby app on release directories; not attempted |
| micronaut-security-oauth2 CVE-2023-36820 | Java build of the app; not attempted |
| Jenkins oic-auth CVE-2024-47806 / 47807 | Jenkins WAR and plugin download; not attempted |
| yiisoft/yii2-authclient CVE-2023-50714 | no application source in the repository (PREDICTION.md only) |
| concrete5 CVE-2022-43693 | external Concrete as IdP, not Keycloak; not attempted |
| kiali (GHSA-ggjr-2f7v-vhq4) | needs a Kubernetes cluster |
| wildfly-elytron-http-oidc (CVE-2024-12369), pac4j-oidc (GHSA-xhw6-hjc9-679m), oic (GHSA-4fjv-pmhg-3rfg), spring-security-oauth2-client (CVE-2022-31690), google-oauth-client (GHSA-hw42-3568-wj87) | no deployment in the repository; not attempted |
| Nginx-UI (GHSA-44xr-mrhh-qm78) | IdP is Casdoor, not Keycloak; the harness supports Keycloak only |
| sensiolabs/connect (GHSA-6wqp-7g94-f69j) | bound to SymfonyConnect (proprietary IdP) |

The MSC Drawer population also contains the earlier `RESULTS.md` cases (fastapi-sso, Authlib csrf, better-auth,
fastapi-users, Mattermost, Vikunja), which are not repeated here.

## Leftovers

- Containers created and to be removed: `ssomon-all-kc` (Keycloak), `ssomon-all-wnet`, `ssomon-all-cnet`,
  `ssomon-all-app` (if still present).
- Image created and to be removed: `ssomon-worker:57ae698` (about 2.3 GB). The `alpine/socat` image was present before
  and is not removed.
- Scratch (not in the project): `/private/tmp/claude-501/s/326614501222/scratchpad/ssomonitor` (raw runs, adapted
  files, upstream clone).
- Changed in the project: `pairs.json` (six new pairs added; the original seven unchanged), new files `RESULTS-all.md`,
  `ssomon_all.py`, `compare_all.py`, `comparison-all.json`, new run directories under `runs/`. No other tracked file
  changed. Nothing committed or pushed.
