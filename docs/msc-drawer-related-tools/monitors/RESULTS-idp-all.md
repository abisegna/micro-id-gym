# Bulwark IdP proxy monitor on the IdP advisories of the population: partial run (2026-12-13)

Status: PARTIAL. One case is complete (node-oauth2-server, CVE-2026-41213). One case is partly run (Spring Authorization
Server, CVE-2026-41008: 2 of 12 monitored runs). The other applicable cases are not run in this session. Nothing here
counts "not run" as "does not detect".

Criterion (unchanged): the monitor's verdict or blocking action differs between the affected and the fixed release.
Blocking on both releases is a protection, not a distinction.

## Harness

- `idp_monitor_all.py` (new): Bulwark's `monitor_idp.py` (secgroup/bulwark-experiments, commit 3a6db12, unchanged), in
  mitmproxy 5.0.1 reverse mode, Mongo 4.4 for its table. Monitor on 127.0.0.1:10600; servers on 10601 (node), 10602
  (Spring), 10603 (better-auth), 10604 (Gitea); containers and network `msc-idpall-*`.
- `bulwark/idp/pre_all.py` (new): adapter that also gives the monitor the client credentials of an HTTP Basic
  Authorization header, and restores the request afterwards. `post.py` is unchanged.
- Client drivers are requests-based (no browser). The authorization request and the token request go through the
  monitor; the login is outside the protocol. Each run is in `runs/bulwark-idp-all/<case>-<release>-<scenario>-<k>/`
  (`run.json`, `flow.log`, `monitor.log`, `monitor_table.txt`); baselines without monitor in `runs/none-idp-all/`.
- `idp_all_tables.py` (new): counts the `run.json` files.
- Adaptation applied to every run, monitored or not: a 2 s pause after the authorization response (`settle()`). The
  monitor writes the code into its table after it has released the response; a token request sent at once is refused
  (`Match failed` in `monitor.log`, 500 to the Client). Seen in node-i5-5.2.1-conforming-1 before the pause was added.
  The earlier Authlib runs (RESULTS.md) show the same race (2 of 19 conforming runs).
- Earlier runs (RESULTS.md, Authlib) used ports 9170/9171, outside 10600-10699; they were not repeated.

## Results

### node-oauth2-server, CVE-2026-41213 / GHSA-jhm7-29pj-4xvf (I5): affected 5.2.1, fixed 5.3.0. COMPLETE

| release | scenario | monitor action (runs) | outcome with monitor | outcome without monitor |
|---|---|---|---|---|
| 5.2.1 affected | conforming | allowed (3/3) | token 200 | token 200 |
| 5.2.1 affected | attack (wrong verifier, then short verifier) | BLOCKED 3/3: first request 500, second allowed | 500 no token; 200 token | 400 no token; 200 token |
| 5.2.1 affected | unissued | BLOCKED 3/3 | token 500 | token 400 |
| 5.3.0 fixed | conforming | allowed (3/3) | token 200 | token 200 |
| 5.3.0 fixed | attack | BLOCKED 3/3, both requests 500 | 500; 500 | 400; 400 |
| 5.3.0 fixed | unissued | BLOCKED 3/3 | token 500 | token 400 |

Verdict: the monitor's action differs (affected: short-verifier token allowed; fixed: its refusal answered 500). The
monitor never checks the verifier. The difference comes from its response rule: it passes only 200 answers from the
authorization server and turns every refusal (400) into its 500 page, as the wrong-verifier request shows on the
affected release too. Counted as differs = yes under the criterion, with that explanation. Verdict for I5: not detected by the monitor; the difference comes from its 500 response rule. The monitor does not detect
the flaw. Without the monitor the AS itself separates the releases (attack reproduced on 5.2.1 only).

### spring-authorization-server, CVE-2026-41008 / I10: affected 1.5.7, fixed 1.5.8. PARTIAL

- Monitored, conforming, 1.5.7: 2 runs, token 200 (allowed). Nothing else completed: the remaining monitored runs,
  all attack and unissued runs, the 1.5.8 runs and the no-monitor baseline are NOT RUN. Not counted.
- Driver and monitor configuration are in `idp_monitor_all.py` (SpringAS). Client authentication is client_secret_basic;
  the adapter passes the credentials to the monitor without changing the server.

## Not run (with reason)

Not run in this session. No obstacle was tested for these; they are listed so that they are not read as "does not detect":

- better-auth GHSA-p2fr-6hmx-4528 (I11), 1.6.11 / 1.7.0: driver written (`BetterAuthAS`, `ba_scenarios`), not run.
- Gitea GHSA-m5ch-ppfx-xv3v (CVE-2026-26247, PKCE, 1.25.4 / 1.25.5) and GHSA-5v69-g2m3-3hq3 (CVE-2026-26232, reuse):
  driver written (`GiteaAS`, `gitea_pkce_scenarios`, `gitea_reuse_scenarios`), not run. Expected obstacle: the consent
  page of a new client is a 200 response on the monitored /login/oauth/authorize path, which the monitor refuses
  (its authorization response must be a 3xx redirect with the code).
- Pocket ID I1-I3, Tinyauth I4, Authorizer I12, Backstage I13, Medplum I14 (deployments in msc-drawer-idp/evaluation).
  Pocket ID's authorization endpoint answers in JSON through an API, not with a redirect, so the monitor cannot record the
  code; not verified.
- Spring PKCE CVE-2024-22258 and CXF CVE-2019-12419 (idp-bind1): build trees removed earlier; rebuild not attempted.
- Mattermost CVE-2026-6334 (idp-bind2): the 11.5.x images are not on this machine; not pulled.
- Keycloak CVE-2026-3872, CVE-2026-7571; ZITADEL CVE-2026-55672; OpenAM CVE-2026-48717, CVE-2026-47426; traQ
  CVE-2026-63198; nocodb CVE-2026-47386; better-auth CVE-2026-53518 and CVE-2026-53512; doorkeeper CVE-2026-44476;
  Cloudflare workers-oauth-provider CVE-2025-4143/4144; Backstage CVE-2026-32235: not attempted.

## Not applicable (the monitor sees only /authorize and /token of a code flow)

Device grant (oauthlib CVE-2026-49272, Keycloak CVE-2023-2585); token exchange (Keycloak CVE-2023-0657, CVE-2026-9704;
ZITADEL CVE-2026-56668); JWT bearer (Keycloak CVE-2026-11800; authlib CVE-2026-114618); introspection (CXF CVE-2026-50623,
Admidio CVE-2026-41671); SAML (Admidio CVE-2026-41670, CVE-2026-41669, and the SAML IdP cases); revocation
(Keycloak CVE-2023-0091); parse-server (the Client/backend side, not an IdP).

Excluded by the queue decision (commercial licence or public cloud only): Auth0, Firebase, SharePoint, SAP XSUAA, Fleet,
MCP registry (GitHub Actions OIDC), Flux, Atlassian, Facebook/Spotify, n8n.

## Leftovers

- Containers `msc-idpall-proxy`, `msc-idpall-mongo` and network `msc-idpall-net` were removed when the chain was stopped.
- No image was pulled or built in this session. The existing `msc-monitors-bulwark-idp` and `mongo:4.4` images were used.
- Scratch: `/private/tmp/claude-501/s/326614501222/scratchpad/idpall/` (env file with test values, logs, `rest.sh`).
- Repo: new files `idp_monitor_all.py`, `idp_all_tables.py`, `bulwark/idp/pre_all.py`, `runs/bulwark-idp-all/`,
  `runs/none-idp-all/`, this file. No tracked file was changed; nothing was committed.
