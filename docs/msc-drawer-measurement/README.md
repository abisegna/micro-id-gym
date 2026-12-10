# Wider measurement of unmodified OIDC/OAuth Clients

- `PROTOCOL.md`: phases 1–4 (frozen components, hypotheses, runs, results, drafts for the authors).
- `selection.md`: phase 0 (sources, criteria, order rule, the 60 candidates with exact version and digest, excluded
  candidates).
- `CANDIDATES.csv`: the candidate list of commit `6493f1aa` (positions within each type).
- `sources/`: queries, raw responses and screening decisions; `sources/digests/`: version and digest of each candidate.
  Email addresses in the raw responses (registry maintainers and authors) are replaced with `[email redacted]` (2026-12-10); nothing else in them is changed, and no screening decision depends on them.
- `FAULTS.md`: faults found during the measurement, recorded and not corrected.
- `clients-index.csv`: slug, client id and port of each candidate.
- `clients/`: one folder per candidate (`SPEC.md` gives the format): `client.json`, `SETUP.md` (settings with the
  documentation read, Endpoint List), `PREDICTION.md`, `app/` for libraries, and `trial/` (the trial login of Phase 1.4,
  recorded by MSC Logger, MSC Checker not run).
- `PREDICTIONS.md`: the prediction of each included Client and hypotheses H1-H3 (Phase 1.3).
- `frozen/`: the MSC Logger/Checker jar and the reference models; `frozen/FROZEN.json`: SHA-256 of every frozen
  component (Phase 1.1), checked by the harness at start.
- `evaluation/`: `measure_eval.py` (harness), `browser.py` (driver), `freeze.py`, `HARNESS.md`.

Phase 1 is complete with this commit: 40 included Clients, predictions and Endpoint Lists written, components frozen,
before any MSC Checker run. Runs (Phase 2) follow in later commits.

Test values: the admin passwords and keys in `clients/*/after.*` and `client.json` are throw-away values for local
containers created and removed by the harness; `${SECRET}` and `${HEX}` are filled in at start and never written to disk.
- `runs/`, `results/`: Phase 2 runs (800) and MSC Checker results; `results/results.md`: one row per Client.
- `drafts/`: Phase 4 drafts, not sent. `REPORT.md`: summary and a text proposal for the paper (not applied).
