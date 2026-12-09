# org.glassfish.jersey.security:oauth2-client 4.0.3 (selection 36)

## Images and artifacts

- Runtime: `maven:3.10.2-eclipse-temurin-21` pinned as `maven@sha256:cb4a3b073836d89b4d9d5589abac7d3d4bf1fc68fb748a8aae5c5b31ae877f9c`
  (OCI index digest, Docker Hub, read 2026-12-09). Jersey 4 needs Java 17 or later.
- Library: `org.glassfish.jersey.security:oauth2-client:4.0.3`, Central sha1 `0f454894d7303ca8b4c50488e1c352c3a382241b`.
  `app/pom.xml` imports `org.glassfish.jersey:jersey-bom:4.0.3`, so the server container
  (`jersey-container-grizzly2-http`), injection (`jersey-hk2`) and JSON provider (`jersey-media-json-jackson`, needed
  because the library reads the token response as a `Map` through the registered providers,
  `AuthCodeGrantImpl.java#L355-L390`) are the same release. Plugins pinned: compiler 3.14.1, resources 3.3.1,
  exec-maven-plugin 3.5.1.
- `cmd`: `mvn -B -ntp -C compile exec:java` (`-C` = fail on checksum mismatch against Central's `.sha1`). Build directory
  `/tmp/msc-target`.

## Settings (in `app/src/main/java/msc/App.java`)

The library has no discovery and no configuration file; the values are the arguments of
`OAuth2ClientSupport.authorizationCodeGrantFlowBuilder(clientIdentifier, authorizationUri, accessTokenUri)` and the
builder methods, as in the Jersey user guide, chapter "Security", example "Building OAuth 2 Authorization Flow"
(https://eclipse-ee4j.github.io/jersey.github.io/documentation/latest/security.html, section "OAuth 2 Support"; source
`docs/src/main/docbook/security.xml` at tag 4.0.3, lines 805-823).

| Setting | Value |
|---|---|
| `ClientIdentifier` | `msc-m-org-glassfish-jersey-security-oauth2-cli`, secret from env `CLIENT_SECRET` (= `${SECRET}`) |
| `authorizationUri` | `http://localhost:8080/realms/msc-study/protocol/openid-connect/auth` |
| `accessTokenUri` | `http://localhost:8080/realms/msc-study/protocol/openid-connect/token` |
| `redirectUri` | `http://localhost:4136/cb` |
| `scope` | `openid email profile` |
| Grizzly base URI | `http://0.0.0.0:4136/` |

The user guide leaves the storage of the flow object between `start()` and `finish()` to the application ("the
finish part will be invoked as a handler of redirect request"); the app keeps it in memory keyed by a random `sid`
cookie. The upstream web-application example (`examples/oauth2-client-google-webapp`) is no longer in the repository at
4.0.3 (commented out in `examples/pom.xml`, line 110).

## Endpoints used by the harness

- `start` `/login`: builds the flow, calls `flow.start()` and answers 302 to the returned authorization URI.
- `cb` `/cb`: calls `flow.finish(code, state)`; register exactly `http://localhost:4136/cb`.
- `ready` `/`: static page.
- `protected_page` `/protected`: 200 with `msc-protected-ok` only for a `sid` whose `finish()` returned an access
  token; otherwise 401.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/login`, callback `/cb` on localhost:4136). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4136 | `/login` | GET |
| Client | localhost:4136 | `/cb` | GET |

Labels of the Client endpoints:

- `Callback`:  `/cb`
- `LoginInit`:  `/login`
- `AuthRedirect`:  `/login` with response_type, client_id, redirect_uri
