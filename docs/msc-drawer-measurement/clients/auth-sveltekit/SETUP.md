# @auth/sveltekit 1.11.3 (selection 32, library)

## Images and packages

- Runtime: `node:24.23.0-bookworm-slim`, index digest
  `sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f` (Docker Hub, anonymous HEAD, OCI image
  index, 2026-12-09).
- Library: `@auth/sveltekit@1.11.3`, integrity
  `sha512-nfI/CFHD9hpJG4W+u+xtMrw9XSrA1k6kbgbGc9PvbiEf67oPMuzLAvLDj6/3yd98kFz+51Rq04JLBckKp8T5Kg==`
  (clients-index.csv). It depends on `@auth/core` `0.41.3` exactly (which uses `oauth4webapi` `^3.3.0`, 3.8.9 on
  2026-12-09). `cmd` runs `npm install`, compares version and integrity recorded in `package-lock.json` for
  `node_modules/@auth/sveltekit` with `LIB_VERSION`/`LIB_INTEGRITY` (stops on mismatch), builds with `vite build` and
  starts the adapter-node server (`node build`).
- Framework, exact versions in `app/package.json`: `@sveltejs/kit@2.70.4` (last 2.x; @auth/sveltekit 1.11.3 peer is
  `^1 || ^2`), `svelte@5.60.2`, `vite@8.4.2`, `@sveltejs/vite-plugin-svelte@7.3.3`, `@sveltejs/adapter-node@5.5.8`.

## Routing code (`app/`)

- `src/auth.js` + `src/hooks.server.js`: README of the package (module doc,
  https://github.com/nextauthjs/next-auth/blob/%40auth/sveltekit%401.11.3/packages/frameworks-sveltekit/src/lib/index.ts#L15-L51)
  with the custom OIDC provider of the Auth.js guide "Configuring OAuth providers > Use your own provider"
  (https://authjs.dev/guides/configuring-oauth-providers; source at the tag:
  https://github.com/nextauthjs/next-auth/blob/%40auth/core%400.41.3/docs/pages/guides/configuring-oauth-providers.mdx#L176-L194):
  `{ id: "msc", name: "MSC", type: "oidc", issuer, clientId, clientSecret }`. No `checks` given (library default).
- `trustHost: true`: required to run outside Vercel/Cloudflare ("Deployment > Docker",
  https://authjs.dev/getting-started/deployment#docker). It must be in the config: in a production build
  @auth/sveltekit sets `trustHost ??= dev` (false) before @auth/core reads `AUTH_TRUST_HOST`
  (`src/lib/env.ts` L10 at the tag), so the environment variable alone is ignored.
- `src/routes/+page.server.js` + `+page.svelte`: landing page with the session (`event.locals.auth()`,
  https://authjs.dev/getting-started/session-management/get-session?framework=sveltekit).
- `src/routes/me/+server.js`: page after login → 200 `{"email": ...}` with a session, 401 otherwise.
- Build scaffolding only: `svelte.config.js` (adapter-node), `vite.config.js` (`sveltekit()` plugin), `src/app.html`.

## Settings

| Setting | Value | Doc |
|---|---|---|
| `AUTH_SECRET` | `${HEX}` | https://authjs.dev/getting-started/deployment#auth_secret |
| `OIDC_ISSUER` → provider `issuer` | `http://localhost:8080/realms/msc-study` (discovery at `/.well-known/openid-configuration`) | guide above |
| `AUTH_CLIENT_ID` / `AUTH_CLIENT_SECRET` → `clientId`/`clientSecret` | `msc-m-auth-sveltekit` / `${SECRET}` | guide above |
| `trustHost` | `true` (in `src/auth.js`) | https://authjs.dev/getting-started/deployment#docker |
| `ORIGIN` | `http://localhost:4132` | https://svelte.dev/docs/kit/adapter-node#Environment-variables |
| `HOST` / `PORT` | `0.0.0.0` / `4132` | same |

Scope: not set; @auth/core uses `openid profile email` for OIDC providers (`packages/core/src/lib/utils/providers.ts`
L85, `lib/actions/signin/authorization-url.ts` L118 at the tag). Cookies: Auth.js uses secure cookies only for https
URLs, nothing to disable.

## Paths and how they were found

- Redirect URI to register: `http://localhost:4132/auth/callback/msc` (`[origin]/auth/callback/[provider]`, module
  doc L58-L62; base path `/auth`, `src/lib/env.ts` L11).
- `driver_start` `/auth/signin`: built-in sign-in page of @auth/core (GET `signin`, `packages/core/src/lib/index.ts`
  L54) with a form per provider POSTing to `/auth/signin/msc`.
- `start` `/auth/signin/msc` (POST) → 302 to the IdP. @auth/sveltekit disables the Auth.js CSRF token
  (`skipCSRFCheck`, `src/lib/env.ts` L12) and relies on SvelteKit's origin check
  (https://svelte.dev/docs/kit/configuration#csrf): a form POST without `Origin: http://localhost:4132` gets 403, so
  the driver must send that header (browsers do).
- `ready` `/auth/providers` (JSON 200).
- `protected_page` `/me`: 200 with `tester@example.org` only with a session cookie, 401 otherwise.
- First start: `npm install` + `vite build` take minutes.

## Endpoint List (filled after the trial login)
