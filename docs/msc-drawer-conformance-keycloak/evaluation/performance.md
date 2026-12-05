# Cost of the check and of the capture (Section 7 of the paper, "Effort and cost")

Measured on an Apple M1 laptop, 2 December 2026, with the MSC Logger and MSC Checker of commit 9ae6822.

- MSC Checker: `java -cp msc-logger-2.jar eu.fbk.msclogger.conformance.Checker <model> evaluation/traces/*.jsonl --json /dev/null`
  on the 310 derived traces stored in `evaluation/traces` (3,210 events): 0.52 s, 0.25 s, 0.37 s wall time in three
  runs, including the start of the Java virtual machine.
- Standalone proxy: 220 GET requests (20 warm-up, 200 measured) to the authorization endpoint of Keycloak 26
  (`/realms/msc-study/protocol/openid-connect/auth?...`), directly and through listener 8081 of the proxy, with the
  configuration `config/oidc-keycloak.json` and the web app disabled: median 19.6 ms direct, 20.4 ms through the proxy
  (95th percentile 31.2 ms and 25.9 ms).
- Configuration size: `config/oidc-keycloak.json` 38 non-empty lines (5 endpoints, 8 labeling rules, 20 metadata
  fields); `../../msc-drawer-conformance-dex/config-dex.json` 32 lines (7 endpoints, 8 rules); reference model
  `frontend/msc-logger-2/config/reference-oidc-code-confidential.json` 45 lines (5 transitions, 7 constraints).
