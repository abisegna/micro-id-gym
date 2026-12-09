# com.google.oauth-client:google-oauth-client-servlet 1.39.0 (selection 50)

**Proposed exclusion: E4 (the library leaves the state check to the caller).** See `PREDICTION.md`: the servlet
helpers send no `state` and do not check one; the Javadoc tells the application to add it by overriding
`onAuthorization`, and nothing in the callback servlet compares it. The configuration below is complete and runnable
in case the exclusion is not confirmed; it does not add a state of its own (that would be the workaround the brief rules
out).

## Images and artifacts

- Runtime: `maven:3.10.2-eclipse-temurin-21` pinned as `maven@sha256:cb4a3b073836d89b4d9d5589abac7d3d4bf1fc68fb748a8aae5c5b31ae877f9c`
  (OCI index digest, Docker Hub, read 2026-12-09).
- Library: `com.google.oauth-client:google-oauth-client-servlet:1.39.0`, Central sha1
  `372fdcdfa226111cf35d9092410fce552413f921`; with `google-oauth-client:1.39.0` and `google-http-client-bom:1.43.3`
  (the `project.http.version` of `google-oauth-client-parent-1.39.0.pom`), `jakarta.servlet-api:5.0.0` provided (the
  parent's `project.jakarta-servlet-api.version`). Plugins pinned: compiler 3.14.1, resources 3.3.1, war 3.4.0,
  jetty-maven-plugin 11.0.26 (Jakarta Servlet 5.0).
- `cmd`: `mvn -B -ntp -C jetty:run` (`-C` = fail on checksum mismatch against Central's `.sha1`). Build directory
  `/tmp/msc-target`.

## Settings (in `app/src/main/java/msc/Flow.java`)

Taken from the sample in the class Javadoc of the jakarta `AbstractAuthorizationCodeServlet` /
`AbstractAuthorizationCodeCallbackServlet` (https://github.com/googleapis/google-oauth-java-client/blob/v1.39.0/google-oauth-client-servlet/src/main/java/com/google/api/client/extensions/servlet/auth/oauth2/jakarta/AbstractAuthorizationCodeServlet.java#L50-L87)
and the library guide https://github.com/googleapis/google-oauth-java-client/blob/v1.39.0/docs/oauth-2.0.md ("Servlet authorization code flow").

| Setting | Value |
|---|---|
| `AuthorizationCodeFlow.Builder` access method | `BearerToken.authorizationHeaderAccessMethod()` |
| transport / JSON | `NetHttpTransport`, `GsonFactory` |
| token server URL | `http://localhost:8080/realms/msc-study/protocol/openid-connect/token` |
| client authentication | `BasicAuthentication(client_id, CLIENT_SECRET)` (env, = `${SECRET}`) |
| client id | `msc-m-com-google-oauth-client-google-oauth-cli` |
| authorization server URL | `http://localhost:8080/realms/msc-study/protocol/openid-connect/auth` |
| scopes | `openid`, `email`, `profile` |
| credential store | `MemoryDataStoreFactory` (the Javadoc uses JDO; in-memory is the library's own store) |
| `getRedirectUri` | `http://localhost:4150/oauth2callback` (the Javadoc's `/oauth2callback`) |
| `getUserId` | the servlet session id (the Javadoc: "Most commonly ... the session id itself") |
| Jetty `httpConnector` | host `0.0.0.0`, port `4150`, context `/` (https://jetty.org/docs/jetty/11/programming-guide/maven-jetty/jetty-maven-plugin.html) |

## Endpoints used by the harness

- `start` `/protected`: `MainServlet` (extends `AbstractAuthorizationCodeServlet`); without a stored credential for the
  session it answers 302 to the authorization endpoint (`#L130-L134`, `#L189`).
- `cb` `/oauth2callback`: `CallbackServlet` (extends `AbstractAuthorizationCodeCallbackServlet`); register exactly
  `http://localhost:4150/oauth2callback`. On success it redirects to `/protected`.
- `ready`: null (wait for the port; every page either redirects or needs a session).
- `protected_page` `/protected`: 200 with `msc-protected-ok` once a credential with an access token is stored for the
  session.

## Endpoint List (filled after the trial login)
