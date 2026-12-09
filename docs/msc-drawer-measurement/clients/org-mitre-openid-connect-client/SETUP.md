# org.mitre:openid-connect-client 1.3.4 (selection 22)

## Images and artifacts

- Runtime: `maven:3.10.2-eclipse-temurin-8` pinned as `maven@sha256:3f420db25d46b8dfca245b45949f5e042ced41d83bd30f8e4fa51ddd6d89f7a3`
  (OCI index digest, Docker Hub, read 2026-12-09). Java 8 because 1.3.4 is built for `java-version` 1.8 with Spring 4.3.22
  and Spring Security 4.2.11 (`openid-connect-parent-1.3.4.pom`).
- Library: `org.mitre:openid-connect-client:1.3.4`, Central sha1 `0b97b263c13a51e4add555551216b590e72e9921`.
  `app/pom.xml` imports `org.mitre:openid-connect-parent:1.3.4` as a BOM (exactly as the upstream example
  https://github.com/mitreid-connect/simple-web-app/blob/master/pom.xml does), so every Spring, Nimbus, Jackson and
  SLF4J version is the one MITREid 1.3.4 was released with. Plugins pinned: compiler 3.13.0, resources 3.3.1, war 3.4.0,
  jetty-maven-plugin 9.4.58.v20250814 (Servlet 3.1 container, Java 8).
- `cmd`: `mvn -B -ntp -C jetty:run` (`-C` = fail on checksum mismatch against Central's `.sha1`). Build directory
  `/tmp/msc-target`.

## Settings

All in `app/src/main/webapp/WEB-INF/servlet-context.xml`, which is the upstream example's
`src/main/webapp/WEB-INF/spring/appServlet/servlet-context.xml` reduced to the beans it uses
(https://github.com/mitreid-connect/simple-web-app/blob/master/src/main/webapp/WEB-INF/spring/appServlet/servlet-context.xml;
client documentation: https://github.com/mitreid-connect/OpenID-Connect-Java-Spring-Server/wiki/Client-configuration).

| Setting | Value |
|---|---|
| `StaticSingleIssuerService.issuer` | `http://localhost:8080/realms/msc-study` |
| `serverConfigurationService` | `DynamicServerConfigurationService` (fetches `<issuer>/.well-known/openid-configuration`) |
| `StaticClientConfigurationService.clients[issuer]` `clientId` | `msc-m-org-mitre-openid-connect-client` |
| `clientSecret` | `#{systemEnvironment['CLIENT_SECRET']}` (env, = `${SECRET}`) |
| `scope` | `openid`, `email`, `profile` |
| `tokenEndpointAuthMethod` | `SECRET_BASIC` (as in the example; it is also the library default) |
| `redirectUris` | `http://localhost:4122/openid_connect_login` (one URI, so the filter uses it) |
| `authRequestOptionsService` / `authRequestUrlBuilder` | `StaticAuthRequestOptionsService` (no extra options) / `PlainAuthRequestUrlBuilder` |
| Jetty `httpConnector` | host `0.0.0.0`, port `4122`, context path `/` (https://www.eclipse.org/jetty/documentation/jetty-9/index.html#jetty-maven-plugin) |

The example's `HybridIssuerService` (account chooser / WebFinger), dynamic registration and `NamedAdminAuthoritiesMapper`
admin list are not used: the static single issuer is the documented choice for one IdP.

## Endpoints used by the harness

- `start` and `cb` `/openid_connect_login`: `OIDCAuthenticationFilter.FILTER_PROCESSES_URL`
  (`OIDCAuthenticationFilter.java#L106`); without `code` it redirects to the IdP, with `code` it processes the
  response (`#L182-L203`). Register exactly `http://localhost:4122/openid_connect_login`.
- `ready` `/`: public page (`HomeController.home`).
- `protected_page` `/user`: `hasRole('ROLE_USER')` (the provider grants `ROLE_USER` by default), prints
  `msc-protected-ok` and the preferred username; unauthenticated requests are sent to `/openid_connect_login`.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/openid_connect_login`, callback `/openid_connect_login` on localhost:4122). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4122 | `/openid_connect_login` | GET |

Labels of the Client endpoints:

- `Callback`:  `/openid_connect_login` with code
- `Callback`:  `/openid_connect_login` with state
- `LoginInit`:  `/openid_connect_login`
- `AuthRedirect`:  `/openid_connect_login` with response_type, client_id, redirect_uri
