# SiYuan v3.8.12 (selection 3) — DOUBTFUL

## Image

- `docker.io/b3log/siyuan@sha256:3e1b65ce633e437fed4ed440367d0dc316039b02d4554a47bdda16790b6a973d` (tag `v3.8.12`).
  Dockerfile: `EXPOSE 6806`, `ENTRYPOINT ["/opt/siyuan/entrypoint.sh"]`, `CMD ["serve"]`, `RUN_IN_CONTAINER=true`
  (https://github.com/siyuan-note/siyuan/blob/v3.8.12/Dockerfile#L155-L169). No extra service.
- Source read at the tag: https://github.com/siyuan-note/siyuan/tree/v3.8.12 (commit c901a60323f3ad22867145f16ace0cface627b5a).
  OIDC: own code in kernel/model/oidc.go and kernel/model/oidc_provider/provider.go on top of
  github.com/coreos/go-oidc/v3 v3.20.0 and golang.org/x/oauth2 v0.36.0 (kernel/go.mod#L21, #L235).

## Settings

All documented in the README Docker section (https://github.com/siyuan-note/siyuan/blob/v3.8.12/README.md#L194-L232),
read by `applyOIDCEnvironment` (kernel/model/conf.go#L118-L155).

| Setting | Value | Why |
|---|---|---|
| `SIYUAN_ACCESS_AUTH_CODE` | `${HEX}` | Docker start needs an access code or a *valid* OIDC configuration (kernel/model/conf.go#L545-L552); the OIDC configuration is not valid with an http redirect URL (below), so the access code is set to let the container start |
| `SIYUAN_OIDC_ENABLED` | `true` | README#L224 |
| `SIYUAN_OIDC_PROVIDER` | `custom` | generic OIDC with discovery |
| `SIYUAN_OIDC_ISSUER_URL` | `http://localhost:8080/realms/msc-study` | README#L225; http allowed for loopback issuers (kernel/model/oidc.go#L461-L466) |
| `SIYUAN_OIDC_CLIENT_ID` / `_CLIENT_SECRET` | `msc-m-siyuan` / `${SECRET}` | README#L224, #L226 |
| `SIYUAN_OIDC_SCOPES` | `openid,profile,email` | README#L227 (also the default, kernel/conf/oidc.go#L44-L49) |
| `SIYUAN_OIDC_REDIRECT_URL` | `http://localhost:4103/api/system/oidc/callback` | README#L228: "Public HTTPS callback URL … required for remote browser access" |
| `SIYUAN_OIDC_ALLOW_ALL` | `true` | README#L229; without it a claim rule is required (oidc.go#L471-L473) |

Start command: the entrypoint `chown`s the workspace folder, which the documented `docker run` mounts as a volume
(README#L235-L247); without a volume the folder is created first:
`sh -c "mkdir -p /siyuan/workspace && exec /opt/siyuan/entrypoint.sh serve --workspace=/siyuan/workspace/"`.

## Why doubtful

1. **HTTPS redirect URL required for non-loopback browsers.** For the web flow, a request that is not from loopback
   uses `validatePublicOIDCRedirectURL(Conf.OIDC.RedirectURL)` (kernel/model/oidc.go#L532-L551), which rejects any
   scheme other than https: "Public OIDC redirect URL must use HTTPS" (oidc.go#L563-L576). The browser reaches the
   container through the published Docker port, so the request comes from the Docker gateway, not loopback
   (`IsLocalRequest`, kernel/model/session.go#L480-L496). Expected result: the start call fails with "OIDC login failed"
   and no authorization request is sent. Making the request appear as loopback would not help the measurement: then
   `CheckAuth` lets trusted loopback requests through without any login (session.go#L320-L330), and the redirect URL
   becomes `http://<Host>/api/system/oidc/callback` only if `Host` is a loopback host (oidc.go#L541-L550).
   Likely outcome of the trial: exclusion (E1 does not start with the criterion-4 settings, or E3) — to be decided
   after the trial.
2. **JavaScript start.** The login button calls `POST /api/system/oidc/start` with JSON `{"flow":"web","to":"/"}`
   (kernel/api/router.go#L98; request fields in kernel/apicontract/system.go#L154-L156); the answer is JSON
   `{"code":0,"data":{"authURL":"…"}}`, not a 302 (kernel/model/oidc.go#L162-L227). The driver has to POST and follow
   `data.authURL`.

## Paths and how they were found

- driver_start: `/check-auth` (login page, kernel/server/serve.go#L884); sets the session cookie that carries the
  OIDC binding.
- start: `POST /api/system/oidc/start` (above).
- cb: `/api/system/oidc/callback` (router.go#L99; the only accepted path, oidc.go#L568).
- ready: `/api/system/version` (router.go#L89).
- protected_page: `POST /api/system/getConf` (router.go#L137), behind `CheckAuth`: without a session from a non-loopback
  client it answers 401 JSON (session.go#L241-L330); logged in, 200 with `"code":0`. No server-rendered GET page found
  that is better; method POST (field `method` in client.json).

## Endpoint List (filled after the trial login)
