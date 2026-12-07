# Human annotation of the reported items (protocol fixed before any annotation, 2026-12-07)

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
