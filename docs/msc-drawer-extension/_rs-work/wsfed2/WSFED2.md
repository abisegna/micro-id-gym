# wsfed2: WS-Federation and SAML login advisories against the shipped models

Tag wsfed2. Models: shipped `reference-wsfed-sso.json` (W1-W7) and `reference-saml-sso.json` (S20-S26), unchanged.
No model, Logger or Checker file was edited. No Checker run was made, so there are no checker-report.json files.

Jar: HEAD `frontend/msc-logger-2/msc-logger-2.jar` (commit d756fda1, jar last changed in 982e4c98), `git show HEAD:` copy,
SHA-256 prefix `7a46cc93e83337ac`. Not used: the working-tree jar, which another agent had modified (SHA prefix `7aaff7be`).
The brief's reference prefix `b8bfd6fa1b395a73` is not the HEAD jar.

## Case 1: Apache Fediz, WS-Federation login CSRF (not run: model gap)

- GHSA-fv7x-4hpc-hf9f / CVE-2017-12631 (fediz-spring, fediz-spring2, fediz-spring3): affected < 1.3.3 and 1.4.0 to 1.4.2;
  fixed 1.3.3 and 1.4.3.
- GHSA-whw7-h25v-9qvx / CVE-2017-7661 (fediz-jetty8, fediz-jetty9, fediz-spring2): affected < 1.3.2 (spring2 1.2.4 line
  also listed); fixed 1.3.2 (spring2 1.2.4).
- Advisory text: the plugins accept a WS-Federation response that is not bound to the sign-in the browser started, so
  a security context can be set up from a malicious client's roles.
- Gap: W1-W7 check wreply, token Issuer, token Audience, the signature, and that the served account equals the signed
  subject. Nothing checks the wctx round-trip or that the response answers a request of the same session. An attacker
  token from a genuine login on the same IdP passes W1-W7, and W7 passes too because the served account is the
  signed subject. The missing check is the WS-Federation 1.2 wctx clause (Section 13.2.2, cited from memory, not verified).
- Verdict: not covered by the model. Stopped as the brief requires: no Fediz build, no IdP run, no attack run.

## Case 2: Mattermost SAML signature not mandatory by default (not run: enterprise-only SAML code)

- GHSA-r6j5-fqx9-7qv9 / CVE-2017-18909, go mattermost-server < 3.8.1-0.20170504181128-4f074fed0d65.
- Pair verified with the GitHub compare API on mattermost/mattermost: fix commit 4f074fed0d65 (PLT-6444, 2017-05-04)
  is contained in v3.9.0 and not in v3.8.2. Affected = v3.8.2, fixed = v3.9.0. The commit changes the defaults of
  SamlSettings.Verify and Encrypt from false to true (config/config.json, model/config.go).
- Not run: the open-source tags contain only `einterfaces/saml.go` (the SamlInterface). The DoLogin implementation that
  verifies signatures is registered by the proprietary enterprise build. The team image `mattermost/mattermost-prod-app:3.8.2`
  answers "SAML is not configured or supported on this server" with SamlSettings.Enable = true. Docker Hub has no
  `mattermost/mattermost-enterprise-edition` tags 3.8.2 or 3.9.0.
- This looks like a commercial-licence case, which the queue rule excludes (queue file lists it as queued). Decision for
  the user; this run did not change the queue.

## Codes per cell

None. Neither case produced a Logger recording, so there are no codes, no attack run and no conforming run.

## Obstacles

- Fediz: the flaw class is not in the shipped W model (above).
- Mattermost: SAML is only in the enterprise build; the 3.8.2 and 3.9.0 team images reject SAML. For the record, the first
  two startup errors were config validation only (IdpDescriptorUrl, UsernameAttribute), fixed in the config files
  kept in the scratchpad, not in the repo.

## Cleanup and leftovers

- Containers: `msc-rs-wsfed2-mm-382` and `msc-rs-wsfed2-pg` removed. Network `msc-rs-wsfed2-net` removed.
- Images: `mattermost/mattermost-prod-app:3.8.2` and `:3.9.0` (pulled by this task) removed. `postgres:16` was already
  present and is kept.
- Keycloak realm `msc-rs-wsfed2` created and deleted (HTTP 204). Shared Keycloak and its other realms were not touched.
- Ports 11100 to 11149: nothing listening at the end.
- Scratchpad (not in repo): HEAD jar copy, realm secrets file, Mattermost configs, idp PEM, client list.

## Files

- `WSFED2.md` (this file), `kc_realm.py` (create/delete the single realm `msc-rs-wsfed2`; reads admin credentials in memory
  from the repository Keycloak `.env`, never prints them).
