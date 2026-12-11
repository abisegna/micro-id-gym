# Mattermost CVE-2025-12419 (GHSA-3x39-62h4-f8j6) - reproduction notes (2026-12-11)

Images (unchanged, amd64 under emulation, no licence file; the server self-installs the free "Entry" licence, OpenID enabled):
mattermost/mattermost-enterprise-edition:11.0.3 (affected) and :11.0.4 (fixed). Postgres 16 on a private network.

Files: `start.sh` (containers), `setup_keycloak.py` (Keycloak Client msc-unseen-mattermost + users mm-carol, mm-att-a, mm-att-b),
`mattermost_flow.py` (scenarios setup / conforming / attack / attack-control; python requests, browser via env UA_PROXY).

## Root cause
State-token Extra = `email + ":" + action + ":" + MMOAUTH-cookie`. 11.0.3 compares the concatenation; 11.0.4 splits on ':'
(exactly 3 parts) and compares each part. `email` is the address given to the email->SSO switch. Mattermost validates
emails on normal saves, but `CompleteSwitchWithOAuth` -> `Store.UpdateAuthData` writes the IdP-asserted email *without*
validation, so an account can obtain an email with colons (still true on 11.0.4; only the state check was fixed).

## Attack (two IdP users of the attacker + one ordinary email account)
Prep (outside the capture):
0. attacker (email account att@mm.test) patches its profile to match mm-att-a's claims (username/first/last name), so
   later SSO logins do not re-save (re-validate) the account.
1. switch email->SSO, authenticate at Keycloak as mm-att-a whose `email` claim is `victim@mm.test:email_to_sso:z`
   -> account email becomes `victim@mm.test:email_to_sso:z` (unvalidated).
2. SSO login as mm-att-a, then switch SSO->email (sets a password; email kept).
Attack (attacker's browser, via UA_PROXY):
3. `POST /api/v4/users/login/switch` {email: `victim@mm.test:email_to_sso:z`, new_service: openid} -> stored Extra =
   `victim@mm.test:email_to_sso:z:email_to_sso:C`, cookie MMOAUTH=C, state = b64 JSON {action, email, token}.
4. authenticate at Keycloak as mm-att-b (never used in Mattermost) -> callback `/signup/openid/complete?code&state`.
5. the browser changes, in the callback: `state.email` -> `victim@mm.test` (action, token unchanged; state re-encoded)
   and the cookie `MMOAUTH` -> `z:email_to_sso:` + C. 11.0.3 rebuilds `victim@mm.test:email_to_sso:z:email_to_sso:C` = stored
   Extra, accepts, redeems the code and runs CompleteSwitchWithOAuth(email=victim) -> victim's account bound to mm-att-b's sub.
6. SSO login as mm-att-b lands in the victim's account.

## Evidence (dev runs, back channel direct to Keycloak: `start.sh REL 5200 host.docker.internal:8080`)
- 11.0.3: conforming OK; attack 3/3 -> callback 307 /login?extra=signin_change, victim email=attb@mm.test
  auth_service=openid, mm-att-b logged in with the victim's user id. attack-control (cookie unchanged) -> 400,
  log "Extra token value does not match token generated from state".
- 11.0.4: conforming OK; attack -> callback 400, log "invalid token format: expected exactly 3 parts separated by ':',
  got 5"; victim unchanged; mm-att-b gets its own new account. Prep steps 0-2 still succeed on 11.0.4.

## Harness
`start.sh REL PORT` defaults the back channel to host.docker.internal:8082 (MSC Logger): Go never proxies `localhost`,
so a socat container (msc-unseen-mm-net-PORT, as for Vikunja) forwards the container's localhost:8080 there; it must
accept origin-form requests. Browser: `UA_PROXY=http://127.0.0.1:8081 python mattermost_flow.py http://localhost:5200 attack`
(prep runs without the proxy). Fresh instance per run: `start.sh`, then `setup`, then one scenario.
Client login endpoint `/oauth/openid/login`; switch init `POST /api/v4/users/login/switch`; callback `/signup/openid/complete`.
Scope is `openid profile` (the Client has no `email` scope; the `email` claim comes from lastName via a Client mapper).
