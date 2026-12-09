# withcoral/coral 1.14.0 (selection 45)

## Images

- Coral server (contains the OIDC Client: its auth server signs users in at the IdP):
  `ghcr.io/withcoral/coral:1.14.0`, pinned as
  `ghcr.io/withcoral/coral@sha256:575af63e1d467206d06144987017a1e7aa9684dce366bda9176c6f3ac57e301f`
  (OCI index digest re-read anonymously from ghcr.io on 2026-12-09; equal to clients-index.csv). The index has only a
  `linux/amd64` image (arm64 hosts need emulation; docs: getting-started/self-host/docker-compose.mdx, "Images").
  Source at the tag v1.14.0: commit `2fcb70307ba1e3d22200cb569d1f711ab0f9d69b`.
- Web UI, needed for a browser sign-in: `ghcr.io/withcoral/coral-web:1.14.0`, pinned as
  `ghcr.io/withcoral/coral-web@sha256:c48eb6db255c50e72700c5d4b28cd4269af50500b6d73bef09b1a5f71611b283`
  (OCI index digest from ghcr.io, 2026-12-09). Same release, built from apps/reef (docker/Dockerfile.reef).
- Database: SQLite in the container's `/var/lib/coral` (default; docker-compose.mdx "With SQLite").

## Settings

Docs: https://withcoral.com/docs/getting-started/self-host/docker-compose and
https://withcoral.com/docs/reference/configuration (sources at the tag: apps/docs/getting-started/self-host/docker-compose.mdx,
apps/docs/reference/configuration.mdx). The TOML is in `coral.toml` (this folder) and is passed as `CORAL_CONFIG`
(the entrypoint writes it to config.toml, docker/entrypoint.sh L1-L12). `client.json` overrides the entrypoint with
`/bin/sh -c` only because the harness env-file cannot carry a multi-line value.

| Setting | Value | Doc |
|---|---|---|
| `[listeners.auth] bind`, `public_url` | `0.0.0.0:4145`, `http://localhost:4145` | configuration.mdx `[listeners.auth]` (L37-L43: "https or loopback http"); the redirect URI is `<public_url>/auth/oidc/callback` (L610; docker-compose.mdx "OIDC client"). Bound on 4145 inside the namespace too, so that coral-web reaches the same URL. |
| `[listeners.web] public_url` | `http://localhost:4245` | L44-L48; must equal `CORAL_WEB_PUBLIC_URL` |
| `[listeners.mcp] bind`, `public_url` | `127.0.0.1:14556`, `http://localhost:14556` | L30-L36 ("Yes, when auth is enabled") |
| `[listeners.grpc] bind` | `127.0.0.1:14555` (coral-web connects here) | L24-L29 |
| `[auth.session] signing_key_env` | `CORAL_SESSION_SIGNING_KEY` | L564-L592; docker-compose.mdx step 2: P-256 key, PKCS#8 DER, base64 (`openssl ecparam -name prime256v1 -genkey -noout \| openssl pkcs8 -topk8 -nocrypt -outform DER \| base64 -w0`) |
| `[auth.provider] issuer`, `client_id`, `client_secret_env` | `http://localhost:8080/realms/msc-study`, `msc-m-coral`, `CORAL_OIDC_CLIENT_SECRET` | L593-L615 (issuer "https, or loopback http"); `bootstrap_owner_subject` is optional and left out |
| `[outbound] loopback` | `http-and-https` | L70-L90: with `[auth]` the default is `deny`; the OIDC provider client is built with this policy (crates/coral-app/src/auth/oidc_mode/sign_in.rs L39-L50, provider_client.rs L186-L200), and the IdP is on loopback http. |
| env `CORAL_OIDC_CLIENT_SECRET` | `${SECRET}` | docker-compose.mdx |
| env `CORAL_SESSION_SIGNING_KEY` | **placeholder `${EC_P256_PKCS8_DER_B64}`: the harness must generate this key per start** (the image has no openssl) | docker-compose.mdx step 2 |
| coral-web: `CORAL_ENDPOINT`, `CORAL_WEB_AUTH_MODE`, `CORAL_WEB_PUBLIC_URL`, `CORAL_WEB_AUTH_ISSUER`, `CORAL_WEB_SESSION_SECRET`, `PORT` | `http://127.0.0.1:14555`, `required`, `http://localhost:4245`, `http://localhost:4145`, `${HEX}` (32 chars, minimum 32), `4245` | configuration.mdx "Web interface" (L690-L705); docker/entrypoint-reef.sh; apps/reef/app/auth/config.server.ts L41-L63 (http allowed only for explicit loopback) |

Usage-data sharing of release builds (configuration.mdx L635-L657) is left at its default.

## Routes and how they were found

- Login path (browser): `http://localhost:4245/login` on coral-web (apps/reef/app/routes.ts L11; routes/login.tsx
  L27-L60) starts a sign-in at Coral's own OAuth server (`/oauth/authorize` on 4145, authorization_server.rs
  L289-L300), which begins the OIDC sign-in, sets a sign-in cookie and redirects to the IdP
  (oidc_mode/sign_in.rs L60-L66; provider_client.rs L211-L238). `start` in client.json is null and `driver_start`
  is the full UI URL until the trial login confirms the chain (the login page may first render a "Sign in" form with
  method GET, login.tsx L97-L104, which needs no JavaScript).
- `cb` = `/auth/oidc/callback` on 4145 (oidc_mode.rs L33, L237). Register `http://localhost:4145/auth/oidc/callback`.
- `ready` = `/readyz` of the auth listener (authorization_server.rs L341-L350).
- `protected_page`: not determined. After the IdP, Coral redirects to the UI's `/auth/callback` with its own code;
  the UI keeps its session in the `coral_web_session` cookie (config.server.ts L3). A UI page under `_protected`
  (e.g. `/workspaces`, routes.ts L30) on port 4245 is the candidate; marker to be found at the trial login.

## Doubts

1. Two browser-facing origins (4145 and 4245): the harness publishes one port per Client (`msc-net -p`), so it needs an
   extra mapping for 4245 (`extra_port` in the service entry is a proposal, not part of SPEC).
2. The signing key cannot be expressed with `${HEX}`.
3. With an `http` UI origin Coral does not mark the UI as a trusted client ("Only HTTPS adds metadata identity and
   client trust; loopback HTTP remains navigation with explicit OAuth registration",
   crates/coral-app/src/auth/config.rs L319-L340). The UI's authorization request may therefore stop at a consent
   page or need a registration; to be seen at the trial login.
4. amd64-only images.

These are set-up costs, not reasons under E1/E2/E4; if the trial login does not complete in 3 hours: **E3**.

All references: https://github.com/withcoral/coral/blob/v1.14.0/<path>#L<n> (Rust sources under crates/coral-app/src/auth/).

## Endpoint List (filled after the trial login)
