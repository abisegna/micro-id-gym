# fish.payara.security.connectors:security-connector-oauth2-client 4.1.0 (selection 60)

## Images and artifacts

- Runtime image: `maven:3.10.2-eclipse-temurin-21` pinned as
  `maven@sha256:cb4a3b073836d89b4d9d5589abac7d3d4bf1fc68fb748a8aae5c5b31ae877f9c` (OCI index digest, Docker Hub, read
  2026-12-09). Connectors 4.1.0 are built for Java 21 (`security-connectors-parent-4.1.0.pom`, `javase.version` 21).
- Library: `fish.payara.security.connectors:security-connector-oauth2-client:4.1.0`, Central sha1
  `7db9bb4568dd078b24e683a1c2ba2707f7fa5406`. The connector is a CDI extension written for the Payara runtime (it uses
  Payara's Soteria fork, `org.glassfish.soteria.cdi.CdiUtils`). The connectors README at tag 4.1.0 says the connectors
  are bundled in the Payara Platform (https://github.com/payara/ecosystem-security-connectors/blob/4.1.0/README.md).
  Payara 7.2026.11 pins `payara.security-connectors.version` 4.1.0
  (https://github.com/payara/Payara/blob/payara-server-7.2026.11/pom.xml, line 274), and the Payara Micro jar
  `fish.payara.extras:payara-micro:7.2026.11` (Central sha1 `58c6d1b60912cd277397e6776d31fcf925ccf4ee`) contains
  `MICRO-INF/runtime/security-connector-oauth2-client.jar` with sha1 `7db9bb4568dd078b24e683a1c2ba2707f7fa5406`
  (equal to the pinned artifact) and `security-connectors-api.jar` equal to `security-connectors-api-4.1.0.jar`
  (sha1 `4d92c26f586b5d2672f54ea186a7290e711f74ea`); both read on 2026-12-09 by a ranged download of the Central jar.
  So the application declares the connector `provided` (Maven still downloads it and checks the sha1) and runs on
  Payara Micro; adding it to the WAR as well would load it twice.
- `cmd`: `mvn -B -ntp -C package` (WAR `ROOT.war` + `payara-micro.jar` copied by maven-dependency-plugin 3.8.1, both
  checked against Central's `.sha1` because of `-C`), then the bundled connector jar is extracted and its sha1 compared
  with the pinned one (start aborts if different), then `java -jar payara-micro.jar --deploy ROOT.war:/ --port 4160
  --nocluster` (Payara Micro command-line options:
  https://docs.payara.fish/community/docs/Technical%20Documentation/Payara%20Micro%20Documentation/Payara%20Micro%20Configuration%20and%20Management/Micro%20Management/Command%20Line%20Options/Command%20Line%20Options.html;
  `--deploy <war>:/` deploys at context root `/`, documented in "Deploy Applications", section "Define Context Root": https://docs.payara.fish/community/docs/Technical%20Documentation/Payara%20Micro%20Documentation/Payara%20Micro%20Configuration%20and%20Management/Micro%20Management/Deploying%20Applications/Deploy%20Applications.html; `--nocluster` disables the Hazelcast data grid, which the Client does not need).
  Other plugins pinned: compiler 3.14.1, resources 3.3.1, surefire 3.5.6 (skipped), war 3.4.0. Build directory
  `/tmp/msc-target`.

## Settings

`@OAuth2AuthenticationDefinition` on `msc.SecurityBean`, as in the Payara documentation "OAuth2 Support"
(https://docs.payara.fish/community/docs/Technical%20Documentation/Public%20API/OAuth%20Support.html):

| Attribute | Value |
|---|---|
| `authEndpoint` | `http://localhost:8080/realms/msc-study/protocol/openid-connect/auth` |
| `tokenEndpoint` | `http://localhost:8080/realms/msc-study/protocol/openid-connect/token` |
| `clientId` | `msc-m-fish-payara-security-connectors-security` |
| `clientSecret` | placeholder; overridden by MicroProfile Config key `payara.security.oauth2.clientSecret` (constant `OAUTH2_MP_CLIENT_SECRET`), given as env `PAYARA_SECURITY_OAUTH2_CLIENTSECRET` = `${SECRET}` (MP Config environment-variable mapping; the connector reads MP Config first, `OAuth2AuthenticationMechanism.java#L236-L241`). The documentation's "Client Secret Aliasing" section lists environment variables / Config API for this. |
| `redirectURI` | `http://localhost:4160/callback` |
| `scope` | `openid` |

Deviation from the preferred `openid email profile`: the mechanism builds the authorization URL by string
concatenation without encoding (`OAuth2AuthenticationMechanism.java#L218-L230`), so a scope with spaces would put raw
spaces into the `Location` header. A single scope avoids that without changing the library.

Doubtful points (not changed): the documentation table says `authEndpoint` and `tokenEndpoint` "must be HTTPS" and
that OAuth2 support "require[s] the use of HTTP/2"; neither is enforced in the 4.1.0 code read (plain `ClientBuilder`
POST, no scheme check), so plain HTTP localhost is expected to work; if it does not, this is an E2-type limitation, not
something to work around. Roles: the OAuth identity store assigns none (documentation, "Important" box), so the
protected servlet allows `**` (any authenticated user, Jakarta Servlet 6.1 section 13.8).

## Endpoints used by the harness

- `start` `/protected`: the mechanism redirects any unauthenticated request for a protected resource to the
  authorization endpoint (`OAuth2AuthenticationMechanism.java#L121-L124`, `#L216-L233`); there is no separate login
  URL.
- `cb` `/callback`: the mechanism acts when the request URL equals `redirectURI` and a `state` parameter is present
  (`#L126-L134`); `CallbackServlet` (the documentation's callback resource) then prints the result. Register exactly
  `http://localhost:4160/callback`.
- `ready` `/`: `IndexServlet` (404 until the WAR is deployed, so the harness may also wait for the "Payara Micro ...
  ready" log line).
- `protected_page` `/protected`: 200 with `msc-protected-ok` once the session is authenticated (`@AutoApplySession`);
  otherwise a 302 to the IdP.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/protected`, callback `/callback` on localhost:4160). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4160 | `/protected` | GET |
| Client | localhost:4160 | `/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/callback`
- `LoginInit`:  `/protected`
- `AuthRedirect`:  `/protected` with response_type, client_id, redirect_uri
