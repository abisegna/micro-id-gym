# Human validation of the 84 reported items

## Protocol in use (revised 2026-12-08, before any annotation)

The blind two-pass protocol below was replaced, before any annotator received a kit, by a validation of the reported
items presented as candidates:

- Annotators: two people who wrote neither MSC Checker nor the reference model (not the first author).
- Material, per operator (24, one run each: the five runs of an operator have identical reports): the event log of
  the MSC Logger; Table 1 of the paper and Tables S4-S5 of the Supplement (basis of each requirement) and the model
  file; the items reported for that run, presented as "candidate deviations" without naming the tool. Built by
  `python3 make_candidate_kit.py <folder> <main.pdf> <supplement.pdf>` (seed 20261208; `key-candidates.json` maps
  identifiers to runs and codes); instructions in `CANDIDATE-INSTRUCTIONS.md`.
  `python3 make_annotator_page.py <kit folder> H1` (or `H2`) writes `annotator.html` into a copy of the kit: an
  offline page that shows each candidate with the event log of its run as a table, the requirement of the model it
  names, and buttons for the label; it exports `labels-H1.csv` in the format of `labels.csv`. It hides the fields
  `anomalous` and `anomalies` of the events (diagnostics of the logger) and computes no label.
  The two model PDFs hold only Table 1 and Tables S4-S5: `make_candidate_kit.py` crops the pages with the boxes in
  `model-crop/`, since the rest of those pages names MSC Checker and reports its results.
- Each annotator labels each candidate `correct`, `wrong`, or `undecided` (with a reason), alone.
- `python3 compare_candidates.py labels-H1.csv labels-H2.csv` computes the counts and Cohen's kappa on the two
  independent files, before the annotators discuss. They then discuss the disagreements and write one final file;
  `python3 compare_candidates.py labels-H1.csv labels-H2.csv labels-final.csv` adds the final counts and the
  comparison with the language-model annotators.
- Measures fixed in advance: correct / wrong / undecided over 84 per annotator and after discussion; observed
  agreement and Cohen's kappa; final labels equal to the classification of the language-model annotators, with the
  list of differences. No expectation on the values is stated; the results are reported as obtained.

## What was done instead (deviation from the protocol above)

The protocol above was not followed. Two security experts who did not write MSC Checker reviewed the 84 items against
the event logs and the model and judged none wrong, as reported by the first author; their labels were not recorded
item by item, so no file of labels, no Cohen's kappa, and no item-level comparison with the language-model annotators
exists. The paper states this. The kit builder and the scorer remain here for a later validation that records labels.

## Repetition with recorded labels (decided 2026-12-08)

The sheet `../../human-annotation/item-review/annotations.xlsx` (added in commit 64022446, removed in 615be884) held a verdict and an evidence line per annotator
for each of the 84 items. Those columns are not used: every evidence line names the run in clear (e.g. `delete-T1-1`), which the kits
replace with identifiers, so they were not written on a blind kit, and the choices on the open cases that the
spreadsheet asked for were not recorded. The validation is repeated under "Protocol in use" above, on the kits built
by `make_candidate_kit.py` with `annotator.html` (one copy per annotator), and scored with `compare_candidates.py`.
The kit `../../human-annotation/` (125 traces, pass 1 and pass 2) is not used for this step.

## Superseded blind protocol (not used)

The precision analysis of `..` used two language-model annotators. This step repeats it with two human
annotators, authors of the paper, on the 84 distinct reported items: the five runs of an operator are scripted
repetitions with identical reports, so the first run of each of the 24 operators, plus one unchanged login, carries
every distinct (operator, code) pair. The annotators are not independent of the tool (they are its authors), which
the paper states; they do not see any report of MSC Checker before the end of pass 1.

1. `python3 make_human_kit.py <folder>` builds the blind kit (25 traces under random identifiers `h01`..`h25`, the
   profile `model.json`, and the same `INSTRUCTIONS.md` as the language-model annotators). One copy per annotator.
2. Pass 1: each annotator works alone and writes `annotations-H1.csv` (or `-H2`) with the columns `run,code,evidence`,
   as in `INSTRUCTIONS.md`. Neither looks at the other's file, at the reports, or at this repository.
3. Pass 2: `python3 make_pass2.py annotations-H1.csv pass2-H1.csv` lists the reported items that H1 did not list;
   H1 fills `verdict` (`real`, `wrong`, `indeterminate`) and `evidence`, without changing pass 1. Same for H2.
4. `python3 compare_human.py` classifies each item as in `../compare.py` (correct: primary or judged present by both;
   wrong: judged wrong by both; indeterminate otherwise), computes Cohen's kappa of the two annotators on the per-item
   verdict (present, wrong, indeterminate), and compares the classification with that of the language-model
   annotators. It writes `human-results.md` and `human-results.json`.

Measures (fixed in advance): correct / wrong / indeterminate over 84; observed agreement and Cohen's kappa of the two
annotators; number of items classified as by the language-model annotators, with the list of differences. No
expectation on the values is stated. Whatever the outcome, the results are reported as obtained.
