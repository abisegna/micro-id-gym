# GHSA-r4v8-9hgx-vm6m (CVE-2018-11047) - Cloud Foundry UAA - A11

Verdict: **NOT-VERIFIABLE** (the discriminating requirement R9 is not evaluable for UAA tokens with the
shipped Logger; detection would require modifying the Logger, which is forbidden).

Jar SHA-256: `1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d`
(`git show HEAD:frontend/msc-logger-2/msc-logger-2.jar`; byte-identical to the working-tree jar).

## Release pair and artefact availability (corrects the earlier "no runnable image" note)

- Affected 4.10.1, fixed 4.10.2 (advisory branch 4.8.0..<4.10.2 / first_patched 4.10.2).
- Docker Hub `cloudfoundry/uaa` carries only modern 77.x tags and `.att` attestation blobs: no 4.x image.
- The deployable web application **is** on Maven Central:
  `org/cloudfoundry/identity/cloudfoundry-identity-uaa/<v>/cloudfoundry-identity-uaa-<v>.war`
  (verified present for 4.5.6, 4.5.7, 4.10.1, 4.10.2, 4.19.0, 4.19.2; 4.19.1 is absent on Maven Central).
- Deployed both wars in `tomcat:8.5-jre8` (Java 8) with HSQLDB (in-memory) and a throwaway JWT signing key +
  SAML SP key supplied through `UAA_CONFIG_YAML`. Both releases started (`/uaa/info` reports 4.10.1 / 4.10.2).

## The attack reproduces at the HTTP level (advisory's own attack, not a reconstruction)

- Client `appclient` (grant types password, refresh_token), user `marissa` with scope scim.read/scim.write/uaa.admin.
- Conforming: present the **access** token to `GET /uaa/Users`. Attack: present the **refresh** token.
- 4.10.1 (affected): refresh token -> HTTP 200 with the user list (vulnerable).
- 4.10.2 (fixed):    refresh token -> HTTP 401; access token -> HTTP 200 (fixed).

## Why MSC Drawer cannot verify it (from the recorded events.jsonl)

- Requirement R9 (`presented_token.kind` in acceptedKinds=["access"]) is the mapped discriminator (R6 the effect).
- The shipped Logger derives `presented_token.kind` from: header `typ`=at+jwt, claim `token_use`, or claim `typ`
  (PresentedToken.java, kind()). A UAA 4.x token carries **none** of these: header is `{"alg":"RS256","kid":"k1","typ":"JWT"}`,
  there is no `token_use` claim and no `typ` claim. The only feature that distinguishes a UAA refresh token is the
  `jti` "-r" suffix, which the Logger does not read.
- Result, recorded in every run: `presented_token.kind = "other"` for **both** the access token and the refresh token.

## Counts from the raw checker-report.json (20 runs; counted from files in runs/<release>/<cell>/)

| release | cell | R9 violated | R6 violated | kind recorded | HTTP |
|---|---|---|---|---|---|
| 4.10.1 (affected) | conforming (access)  | 5/5 | 5/5 | other | 200 |
| 4.10.1 (affected) | attack (refresh)     | 5/5 | 5/5 | other | 200 |
| 4.10.2 (fixed)    | conforming (access)  | 5/5 | 5/5 | other | 200 |
| 4.10.2 (fixed)    | attack (refresh)     | 5/5 | 0/5 | other | 401 |

- R9 is violated 5/5 in **every** cell, conforming included: it does not separate the attack from the conforming
  presentation, because both tokens are `kind="other"`.
- R6 shows a 5/5 (affected attack) vs 0/5 (fixed attack) split, but that split is driven solely by the server's
  HTTP status (served 200 vs denied 401), not by the Logger recognising a wrong token kind; and R6 is also violated
  5/5 in **both** conforming cells (the legitimate access token is wrongly flagged by R9). A conforming cell that
  violates the tested requirement fails the detection criterion. So this is not a valid detection.

Conclusion: faithful deployment and the real attack are reachable, but the shipped Logger cannot tell a UAA
refresh token from a UAA access token, so the advisory's requirement is not evaluable without a Logger change.
Verdict NOT-VERIFIABLE.

Leftovers: none (container, network and tomcat:8.5-jre8 image removed).
