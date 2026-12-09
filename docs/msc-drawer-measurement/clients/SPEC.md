# Per-Client files

Each candidate has a folder `clients/<slug>/` (slug, client id and port in `../clients-index.csv`) with:

- `client.json`: how the harness starts the Client (below);
- `SETUP.md`: what was configured and why, with the documentation read, and the Endpoint List (filled after the
  trial login);
- `PREDICTION.md`: from the documentation or code at the pinned version, with references (URL and line, or file and
  line at the tag): does the Client send `state`? `nonce`? PKCE? Where does it put its credentials in the token request
  (`Authorization` header, or `client_id`/`client_secret` in the body)? Prediction: no token request after a forged or
  removed `state`; where the documentation or code says otherwise, it is written, with the reference;
- for libraries, `app/`: the routing code (a login route, a callback route, a page after login), nothing else.

## Environment seen by the Client

- The Client runs in Docker, in the network namespace of a container `msc-net` that forwards its own
  `localhost:8080` to the Client entry point of MSC Logger, which forwards to Keycloak. So, from inside the Client,
  the IdP is `http://localhost:8080`, exactly the URL the browser uses.
- Issuer `http://localhost:8080/realms/msc-study`; discovery at `/.well-known/openid-configuration`; endpoints
  `.../protocol/openid-connect/auth`, `/token`, `/userinfo`, `/certs`, `/logout`. Plain HTTP.
- One confidential Client registration per candidate: client id `msc-m-<slug>`, secret from the environment variable
  `${SECRET}` (the harness substitutes it), redirection URI `http://localhost:<port><callback path>`.
- Test user: username `tester`, email `tester@example.org` (verified), given name Alice, family name Tester.
- `${HEX}` is replaced by a random 32-hex-character value per start (session secrets, encryption keys).
- The Client is reached by the browser at `http://localhost:<port>`; the harness maps host port `<port>` to the
  container port `cport`.
- No other network access is needed at run time except to pull the pinned images/packages.

## `client.json`

```json
{
  "name": "...", "slug": "...", "type": "application|library", "selection": 1,
  "client_id": "msc-m-<slug>", "port": 4101, "cport": 3080,
  "image": "registry/repo@sha256:<digest of the pinned tag>",
  "env": {"KEY": "value, may contain ${SECRET} and ${HEX}"},
  "cmd": ["optional", "command"], "entrypoint": "optional",
  "volume": "app",            "workdir": "/app",          
  "services": [{"name": "msc-svc-mongo", "image": "mongo@sha256:...", "env": {}, "cmd": []}],
  "start": "/path that starts the login (returns a redirect to the IdP, possibly after one local page)",
  "driver_start": "optional: page the browser opens first, if different from start",
  "cb": "/callback path registered at the IdP",
  "ready": "/path that answers < 500 when the Client is up, or null to wait for the port",
  "platform": "optional: e.g. linux/amd64 for an image without an arm64 variant (also allowed in a service)",
  "ready_status": "optional: exact status that ready must answer (e.g. 200)",
  "after": ["optional one-shot set-up command run once after start, e.g. creating an admin account"],
  "protected_page": {"path": "/...", "success_status": 200, "marker": "text present only when logged in",
                     "method": "optional, POST", "bearer_field": "optional: dotted path of a bearer token in the JSON callback response"},
  "nonce_expected": true,
  "model": "optional: oauth for an OAuth-only Client (frozen OAuth reference model, as passport-oauth2 in S3.5)",
  "start_method": "optional: POST", "start_body_json": {}, "start_form": {"field": "value, {csrf} replaced"},
  "csrf": {"path": "/... GET first, JSON", "field": "dotted path of the token"},
  "start_link": "optional: regex; on the start page the driver follows the first link whose href matches",
  "cb_query": "optional: query string that is part of the registered redirection URI (e.g. ?authclient=x)",
  "start_query": "optional: query of the start URL; ${RUN} is replaced by a new random value per login",
  "start_url_field": "optional: dotted path of the authorization URL in a JSON start response",
  "notes": "short"
}
```

`volume` and `workdir` are for libraries: the folder `app/` is mounted at `workdir` in an official language image
(pinned by digest), and `cmd` installs the library at the pinned version (with its digest checked where the package
manager allows it) and starts the routing code. Services (databases, caches) run in the same network namespace.

The optional start fields reproduce what the login button's JavaScript sends, for Clients whose start is not a plain
GET redirect; the driver follows no links and runs no JavaScript, and `driver_start` is informative only.
