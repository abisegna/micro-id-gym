# OpenFGA CVE-2026-55689 / GHSA-hcxc-wf8j-23hv (resource server, aud check)

- Advisory versions: `go github.com/openfga/openfga <= 1.17.1`; fixed `1.18.0`. Releases run: affected
  `v1.17.1` (arm64), fixed `v1.18.0` (amd64 under emulation; the local arm64 v1.18.0 image was broken).
- Reconstruction of the advisory's own preconditions (NOT a published PoC). authn.method=oidc. The affected
  release runs with issuer only (OPENFGA_AUTHN_OIDC_AUDIENCE unset = the vulnerable config) and accepts a
  token whose aud names another service; the fixed release refuses to start without an audience, so it runs
  with issuer+audience (the fix's mandated config) and rejects the foreign-aud token. This per-release config
  difference IS the fix and is recorded here. attack aud="other-service"; conforming aud="openfga-aud".
- Model: presentation.to=RS, path /stores, bearer; R1 aud, R2 iss, R3, R4, R5, R6. Discriminator R6.
- Verdict (raw checker-report.json, R6): affected-attack 5/5 fail (HTTP 200), fixed-attack 0/5 (HTTP 401),
  conforming 0/5 on both (HTTP 200). R1 (aud) is violated in both attack cells by construction.
- Status: **DETECTED**.
- Run: `venv/bin/python openfga/driver.py` (OpenFGA 11608, IdP 11600, Logger 11610).
