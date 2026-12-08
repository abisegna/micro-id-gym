This kit has not been used: no human annotation was carried out.

# Human annotation of 125 login traces

You will read 125 recorded logins to a test OpenID Connect deployment and list, for each, the deviations from a
written protocol profile that the recorded files document. Some logins are regular; in others a message was changed,
removed, added or repeated while the login ran. You are not told which. Work alone.

## What you receive (and only this)

| Open | What it is |
|---|---|
| `README.md` | this page |
| `profile.md` | the profile: transitions, required fields, constraints, their basis, the rules and the deviation codes |
| `runs/u001` .. `runs/u125` | one login each: `events.jsonl` (messages captured by a passive logger), `browser.log`, `client-token.log` |
| `sheet-A.csv` or `sheet-B.csv` | your pass-1 sheet (A or B, as assigned): one pre-filled row per run |

**Do not open** `KEY-DO-NOT-OPEN/` (it maps identifiers to the changes applied), `pass2/` (it holds the items of
the tool's reports; you receive your part after pass 1), `test-synthetic/`, the other annotator's sheet, or any other
file of the repository (`../`): no reports, logs, scripts or results of the study.

## Order of work

1. Read `profile.md` fully (sections 1-4), then one regular-looking run to learn the format.
2. **Pass 1.** For every run, in any order, write in your sheet one row per deviation:
   `run_id, deviation_code, evidence` (codes and rules: `profile.md`, section 4). Add rows as needed; fill the
   pre-filled row of a run; write `none` if the run conforms; use `code?` when undecided. A spreadsheet editor is
   fine; save as CSV (UTF-8, comma-separated), keeping the header and the column names.
3. Hand the sheet to the coordinator. Pass 1 is then closed: do not change it.
4. **Pass 2.** You receive `pass2-A.csv` (or `-B`): items you did not list, to judge `real`, `wrong` or
   `indeterminate` with evidence (instructions in that file's folder, `pass2/README.md`, given to you then).

Estimated time (an estimate, not a measurement): the 125 runs hold 1140 events (2 to 14 per run, 9 on average).
Reading the profile, 30-45 min; pass 1, about 3-5 min per run, 6-10 h; pass 2, 1-2 min per row, typically
under 1 h (the earlier, automated annotators received 20 and 35 rows). In total about 7-12 h per annotator, best
spread over several sessions.

## Coordinator (not for annotators)

- Kit built by `KEY-DO-NOT-OPEN/build_kit.py` (seed 20261209, `random.Random(seed).shuffle` of the sorted run
  names) from `../runs/` and `../evaluation/wire-report.json`, read-only. `events.jsonl` is a byte-identical copy;
  `browser.log` drops the driver's notes that name or describe the change applied (details in the script);
  `client-token.log` is the Client's `token.log` (empty if absent). Not copied: `rp.log` (raw codes and
  state), `config.json`, `mitm.log`, `proxy.log`. Give each annotator a copy of the folder **without**
  `KEY-DO-NOT-OPEN/`, `pass2/` and `test-synthetic/`. Residual leak: absolute timestamps reveal the order in which
  the runs were executed, which maps to changes only through files of the repository the annotators do not have.
- Pass 2: `pass2/README.md`. Scoring, once both pass 2 sheets are in:
  `python3 score.py sheet-A.csv pass2-A.csv sheet-B.csv pass2-B.csv` writes `results.md` and `results.json`.
- **Classification rule** (that of `../precision/compare.py`): an annotator considers a reported item present if
  listed in pass 1 or judged `real` in pass 2. An item is **correct** if primary (fixed for the change before the
  runs) or present for both annotators; **wrong** if judged `wrong` by both; **indeterminate** otherwise. A distinct
  item (change, code) keeps the category of its five occurrences, or is indeterminate if they differ. `score.py` also
  prints the counts without the exemption of primary items, Cohen's kappa on the pass-2 verdicts and on the
  per-item verdicts, and pass-1 agreement per item. With a very skewed distribution (almost all items present) kappa
  can be near 0 despite high observed agreement: report both.
- The earlier automated annotation, converted to this kit's identifiers, gives with `score.py` the published
  figures (84 distinct: 81 correct, 0 wrong, 3 indeterminate; 420 occurrences: 405, 0, 15).
- `test-synthetic/` holds invented sheets and the output of `score.py` on them, a test of the script:
  **SYNTHETIC — NOT RESULTS**.
