# Bulwark IdP proxy monitor: adaptations

`monitor_idp.py` (secgroup/bulwark-experiments, commit 3a6db12) is used byte for byte. Changed around it:

- Image (`Dockerfile`): mitmproxy 5.0.1 as upstream; `pymongo<4` (the monitor calls `Collection.insert`); `mitmdump`
  instead of `mitmweb`; options `--mode reverse:http://host.docker.internal:9171`, `keep_host_header=true`,
  `flow_detail=0`, `confdir=/tmp/mitmproxy-conf`. MongoDB 4.4 under the alias `mongo-idp`, as the configuration expects.
- `monitor_auth_server.config`: `h = "host.docker.internal:9171"` (the authority mitmproxy reports in reverse mode: the
  upstream), `oauthpath = "/authorize"`, `tokenpath = "/token"`, `appid` = the Client of the case, `appsecret` = a value
  generated per run, `https = "http"` (no TLS locally), `tokenresjson` reads `access_token` instead of `token`.
- `pre.py`, `post.py`: the monitor matches the token request of Bulwark's artificial IdP (GET, parameters and
  client secret in the query). A standard POST token request is shown to the monitor in that form and restored before
  it is sent on. Without this the monitor answers every standard token request with 500.
- Server: `AUTHLIB_INSECURE_TRANSPORT=1`, because the monitor rewrites the request URL (and the Host header) to the
  upstream name, for which Authlib demands https. Set with and without the monitor.
