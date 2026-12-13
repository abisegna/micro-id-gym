# B2, oauthlib device grant: device_code not validated (GHSA-3jp2-3mrg-2vxc, CVE-2026-49272)

Verdict: **DETECTED** (D2: 5/5 attack runs on 4.0.0, 0/5 on 4.0.1; D2 passes in the 10 conforming runs, which
report no violation). Numbers are in `verdicts.txt`, computed from `runs/*/checker-report.json`.

- Releases: PyPI `oauthlib` 4.0.0 (affected) and 4.0.1 (fixed) in `python:3.12-slim`, under the same small server
  (`app/server.py`: device authorization endpoint and token endpoint of the library, public client `device-client`).
- Model: shipped `reference-oauth-device-grant.json`, unchanged (D2 has no deployment value).
- Conforming run: device authorization, approval by the user (outside the capture), token request with the issued code.
- Attack run (the advisory's PoC): token request of the public client with an invented `device_code`.
  4.0.0 answers 200 with an access token; 4.0.1 answers 400 `invalid_grant`.

## Notes

- D2 needed a Checker type (`issued`): the plan's first choice, an existing type, cannot say "no earlier response
  carries this value" when the capture holds more than one device authorization (see the commit message).
- The attack runs also report `missing:T1`, `missing:T2` (no device authorization in the capture) on both releases,
  and `missing:T5`, `unexpected:Error` on 4.0.1 (the refusal). They are the trace of the attack, not of the release.
- On 4.0.0 the library does not call `validate_device_code` at all, so a poll before the approval would also be
  answered with a token; the conforming run sends no such poll.
