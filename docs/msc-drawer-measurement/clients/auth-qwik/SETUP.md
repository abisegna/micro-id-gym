# @auth/qwik 0.9.3 (selection 58, library)

## Images and packages

- Runtime: `node:24.23.0-bookworm-slim`, index digest
  `sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f` (Docker Hub, anonymous HEAD, OCI image
  index, 2026-12-09).
- Library: `@auth/qwik@0.9.3`, integrity
  `sha512-DBQXuds7Inna78djvURx6oCfBZ11hyYM56sEfU03Z4iKpYa4QPSN4UGajGGP1oiYOeJXvnRypKnwzRUqDa2uyQ==`
  (clients-index.csv). It depends on `@auth/core` `0.41.3` exactly (same core as @auth/sveltekit 1.11.3).
  `cmd` runs `npm install`, compares version and integrity recorded in `package-lock.json` for
  `node_modules/@auth/qwik` with `LIB_VERSION`/`LIB_INTEGRITY` (stops on mismatch), builds client and node-server
  bundles, and starts `node server/entry.node-server`.
- Framework, exact versions in `app/package.json`: `@builder.io/qwik@1.20.5`, `@builder.io/qwik-city@1.20.5` (Qwik 1;
  @auth/qwik 0.9.3 is built against 1.19.x and imports `@builder.io/qwik-city`), `vite@7.3.8` (Qwik 1.20 peer
  `vite >=5 <8`).

## Routing code (`app/`)

- `src/routes/plugin@auth.ts`: the usage of the package doc
  (https://github.com/nextauthjs/next-auth/blob/%40auth/qwik%400.9.3/packages/frameworks-qwik/src/index.ts#L15-L27) with
  the custom OIDC provider of the Auth.js guide "Configuring OAuth providers > Use your own provider", Qwik tab
  (https://authjs.dev/guides/configuring-oauth-providers; source at the tag:
  https://github.com/nextauthjs/next-auth/blob/%40auth/core%400.41.3/docs/pages/guides/configuring-oauth-providers.mdx#L156-L175):
  `{ id: "msc", name: "MSC", type: "oidc" }`. The guide reads `import.meta.env.AUTH_CLIENT_ID`, which Vite exposes only
  for `VITE_` variables at build time; instead `clientId`, `clientSecret` and `issuer` are left to @auth/qwik, which
  fills them from `AUTH_MSC_ID`, `AUTH_MSC_SECRET`, `AUTH_MSC_ISSUER` (index.ts L375-L384). No `checks` (library
  default).
- `src/routes/index.tsx`: landing page with `useSession()` (package doc, "Managing the session").
- `src/routes/me/index.ts`: page after login, server endpoint reading `event.sharedMap.get("session")` (package doc,
  "Authorization", index.ts L95-L106) → 200 `{"email": ...}` or 401.
- Build scaffolding only (Qwik City starter with the Node adapter, https://qwik.dev/docs/deployments/node/):
  `vite.config.ts`, `adapters/node-server/vite.config.ts`, `src/entry.ssr.tsx`, `src/entry.node-server.tsx`,
  `src/root.tsx`, `tsconfig.json` (JSX import source).

## Settings

| Setting | Value | Doc |
|---|---|---|
| `AUTH_SECRET` | `${HEX}` | https://authjs.dev/getting-started/deployment#auth_secret ; read at index.ts L351-L361 |
| `AUTH_TRUST_HOST` | `true` (Docker, not Vercel/Cloudflare) | https://authjs.dev/getting-started/deployment#docker ; index.ts L366-L372 |
| `AUTH_MSC_ISSUER` | `http://localhost:8080/realms/msc-study` (discovery) | index.ts L382 ; guide above |
| `AUTH_MSC_ID` / `AUTH_MSC_SECRET` | `msc-m-auth-qwik` / `${SECRET}` | index.ts L379-L380 |
| `ORIGIN` | `http://localhost:4158` | https://qwik.dev/docs/deployments/node/ |
| `PORT` | `4158` (server listens on 0.0.0.0) | `src/entry.node-server.tsx`, Qwik Node starter |

Scope: not set; @auth/core uses `openid profile email` for OIDC providers. Cookies: secure only for https URLs.

## Paths and how they were found

- Redirect URI to register: `http://localhost:4158/auth/callback/msc` (base path `/auth`, index.ts L220 and L350;
  Auth.js callback `{basePath}/callback/{id}`, guide above L196).
- `driver_start` `/auth/signin`: built-in sign-in page of @auth/core, handled by the `onRequest` of the plugin
  (index.ts L218-L236), with a form POSTing to `/auth/signin/msc`.
- `start` `/auth/signin/msc` (POST) → 302 to the IdP. @auth/qwik disables the Auth.js CSRF token (`skipCSRFCheck`,
  index.ts L373). Qwik City's own origin check for form POSTs applies to matched routes; `/auth/*` has no route file,
  so it is expected not to apply, but sending `Origin: http://localhost:4158` (as browsers do) is safe.
- `ready` `/auth/providers` (JSON 200).
- `protected_page` `/me`: 200 with `tester@example.org` only with a session cookie, 401 otherwise.
- First start: `npm install` + two `vite build` runs take minutes.

## Endpoint List (filled after the trial login)
