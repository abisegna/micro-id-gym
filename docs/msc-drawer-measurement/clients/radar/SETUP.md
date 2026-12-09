# skyhook-io/radar v1.23.1 (selection 51)

## Image

- `ghcr.io/skyhook-io/radar@sha256:2d32004cdf0674ba9dd0590ff904eb6e4ccc9a725f4fb605ef208de2bd428bd9` (tag `1.23.1`).
  Image (Dockerfile release stage): distroless, user `nonroot`, `ENTRYPOINT ["/radar", "--listen-address=0.0.0.0"]`,
  `CMD ["--no-browser"]`, port 9280
  (https://github.com/skyhook-io/radar/blob/v1.23.1/Dockerfile). No extra service.
- Source read at the tag: https://github.com/skyhook-io/radar/tree/v1.23.1 (commit d46f9656f38041d86cb82a14cf68ec66b2c155f1).
  OIDC code: `internal/auth/oidc.go` (go-oidc v3.21.0 + golang.org/x/oauth2 v0.38.0, go.mod L18, L45).

## Settings

Radar is configured by command-line flags; the OIDC flags have no environment variables. `cmd` replaces the image CMD
(the ENTRYPOINT keeps `--listen-address=0.0.0.0`).
Flags documented in https://github.com/skyhook-io/radar/blob/v1.23.1/docs/authentication.md#oidc-mode and the
reference table https://github.com/skyhook-io/radar/blob/v1.23.1/docs/authentication.md#configuration-reference
(defined in https://github.com/skyhook-io/radar/blob/v1.23.1/cmd/explorer/main.go#L167-L192).

| Flag | Value | Why |
|---|---|---|
| `--no-browser` | — | image default CMD, kept |
| `--port` | `9280` | documented default, explicit (https://github.com/skyhook-io/radar/blob/v1.23.1/docs/configuration.md, `--port`); not 8080 |
| `--kubeconfig` | `/msc-kube/config` | strictly needed to start (below); docs/configuration.md `--kubeconfig` |
| `--auth-mode` | `oidc` | enables OIDC login |
| `--auth-secret` | `${HEX}` | HMAC key of the session cookie (auto-generated if empty; set for reproducibility) |
| `--auth-oidc-issuer` | `http://localhost:8080/realms/msc-study` | discovery from `<issuer>/.well-known/openid-configuration` (oidc.go L188-L199) |
| `--auth-oidc-client-id` | `msc-m-radar` | |
| `--auth-oidc-client-secret` | `${SECRET}` | |
| `--auth-oidc-redirect-url` | `http://localhost:4151/auth/callback` | required in OIDC mode (server.go L380-L382); docs example `https://radar.example.com/auth/callback` |
| `--auth-oidc-scopes` | `openid,email,profile` | default is `openid,profile,email,groups`; the docs say to drop `groups` for IdPs that reject unknown scopes (authentication.md "Scopes"); the test realm has no `groups` client scope |

Left at defaults: `--auth-oidc-enable-pkce=false` (opt-in, main.go L192), username claim `email`, no backchannel logout.

Kubeconfig (strictly needed to start): with no in-cluster service account and no kubeconfig, Radar stops at start
(`app.InitializeK8s` → `log.Fatalf`, cmd/explorer/main.go L594-L598; internal/k8s/client.go L236-L240). There is no
cluster in this set-up, so the folder `kube/` is mounted at `/msc-kube` (`volume`/`workdir`) with a placeholder
kubeconfig whose server `https://127.0.0.1:6443` is unused. Parsing it needs no network; the HTTP server, including the
OIDC routes, starts (main.go L612-L616) before the cluster connection is attempted (main.go L634), which only retries
in the background. Radar shows a disconnected cluster after login; the login does not depend on it.

Plain HTTP: flow cookies (state) are `Secure` only over TLS (oidc.go L410-L420); the session cookie is always
`Secure` (oidc.go L631-L636); the code logs a warning only for non-loopback HTTP hosts (oidc.go L80-L98). The driver
sends Secure cookies to `http://localhost`, as browsers do.

## Paths and how they were found

- start: `/auth/login` (server.go L549, `HandleLogin`, oidc.go L437-L473): sets the state cookie and answers 302 to the
  IdP. The SPA sends unauthenticated users there by a plain navigation.
- cb: `/auth/callback` (server.go L550, `HandleCallback`, oidc.go L475-L656); redirect URL is the flag value.
- ready: `/api/health` (server.go L632, `handleHealth`, exempt from auth, middleware.go L207-L210), 200 JSON.
- protected_page: `/api/auth/me` (server.go L644, `handleAuthMe`, server.go L5634-L5673) is a "soft auth" path
  (middleware.go L226-L229): 200 in both cases, with `username` (the email claim, `tester@example.org`) only when the
  session cookie is valid. Hence marker `tester@example.org`.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/auth/login`, callback `/auth/callback` on localhost:4151). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4151 | `/auth/login` | GET |
| Client | localhost:4151 | `/auth/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/auth/callback`
- `LoginInit`:  `/auth/login`
- `AuthRedirect`:  `/auth/login` with response_type, client_id, redirect_uri
