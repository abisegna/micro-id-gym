# FlyteAdmin CVE-2022-31145 / GHSA-qwrj-9hmp-gpxh (resource server, exp check)

- Advisory versions: `go github.com/flyteorg/flyteadmin < 1.1.31`; fixed `1.1.31`. Releases run: affected
  `v1.1.30`, fixed `v1.1.31` (official images cr.flyte.org, under linux/amd64 emulation).
- Reconstruction (from the advisory description; NOT a published PoC). With an external IdP, FlyteAdmin as
  resource server accepted access tokens after expiry. The local IdP mints a validly-signed token
  aud=flyteadmin-api; conforming exp in the future, attack exp in the past (iat 2h ago, exp 1h ago). A real
  IdP cannot issue an expired token, hence the local issuer.
- Model: presentation.to=RS, path /api/v1/projects; R1 aud, R2 iss, R3 time, R4, R5, R6. Discriminator R6.
- Verdict (raw checker-report.json, R6): affected-attack 5/5 fail (HTTP 200), fixed-attack 0/5 (HTTP 401),
  conforming 0/5 on both (HTTP 200). R3 (time) is violated in both attack cells by construction.
- Status: **DETECTED**.
- Run: `venv/bin/python flyteadmin/driver.py` (postgres + fake-kube stub + IdP 11600; admin 11603, Logger 11610).
