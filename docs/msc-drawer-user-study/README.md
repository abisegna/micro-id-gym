# MSC Drawer vs. ZAP: user study replication package

Data and analysis scripts of the controlled user study (Section 5) in *MSC Drawer: Passive Conformance Testing of Identity Management Protocols*. A preliminary account appeared at ETAA 2020.

The study was run at the University of Trento on 27 November and 17 December 2019, with 42 students and the 2019 version of MSC Drawer. Participation was voluntary, and all participants gave their informed consent, which covered the public release of the anonymized data. Participants are identified only as `P01`–`P42`.

## Design

Each participant was assigned two labs, each on a different system with a different tool; 38 completed both.

| Group | Lab 1 | Lab 2 | Participants |
|---|---|---|---|
| A | S1 with ZAP | S2 with MSC Drawer | 12 |
| B | S1 with MSC Drawer | S2 with ZAP | 11 |
| C | S2 with ZAP | S1 with MSC Drawer | 11 |
| D | S2 with MSC Drawer | S1 with ZAP | 8 |

- **S1:** a missing check of `redirect_uri`. **S2:** a missing check of `state`.
- Groups were formed to balance the background reported in the profiling survey.
- Four participants (three in Group A, one in Group C) left before Lab 2. Their Lab 2 answers are `NA`.
- Questions 1–4 ask for the roles and the authorization endpoint, and are identical for both systems. Questions 5–9 ask for the evidence of the vulnerability. The wording of the questions and the description of the training are in [study-material.md](study-material.md); the accepted answers are in [rubric.md](rubric.md). The correct answers per question and the session durations are in [results-per-question.md](results-per-question.md); the feedback questionnaires in [feedback.md](feedback.md).

## Data (`data/`)

| File | Content |
|---|---|
| `answers.csv` | One row per participant × lab × question (756 rows), with `correct` coded 1/0/NA (the grade, not the original answer text) |
| `sessions.csv` | One row per participant × lab (84 rows), with `completed`, `duration_min`, `n_correct`, `consulted_internet` |
| `questionnaire_lab1_intermediate.csv` | Feedback after Lab 1 (38 responses) |
| `questionnaire_lab2_final.csv` | Feedback after Lab 2 (36 responses) |

On the 1–5 scale of Q1 and Q2, answers 4–5 count as Yes. Q4 (Internet consultation) was coded by hand from free text. One test submission was removed.

## Analysis (`analysis/`)

The scripts need R with `lme4`. The `coin` package is optional and enables the exact Wilcoxon test. Run them from this folder.

| Script | Paper | Content |
|---|---|---|
| `analysis.R` | Section 5.2, Table 3, `feedback.md` | Main model `correct ~ tool + lab + item + (1 + tool \| participant)`, likelihood-ratio tests, robustness variants, per-participant Wilcoxon test, feedback counts |
| `sensitivity.R` | Section 5.2, Table 3 | Effect of Tool on roles (Q1–Q4) vs. vulnerability (Q5–Q9) questions, without Q5, with Q7–Q8 as one task, and session duration |
| `glmm_check.py`, `robustness_check.py` | Table 3 | Independent Python 3 implementation of the random-intercept variants, with no dependencies |
| `item_exclusion.R` | Section 5.2 | Main model without question 1 on S2 (tool-specific scoring rule) and without question 3 |
| `regrading_bound.R` | Section 5.2 | Main model with every ZAP answer to question 1 on S2 counted as correct, the bound most favourable to ZAP (17 of 22 answers recoded): OR 0.58 [0.38, 0.90], p = 0.014 overall; not significant on questions 1-4 (p = 0.45) |

Each R script has its output in a `*_output.txt` file with the same name.

```
Rscript analysis/analysis.R
Rscript analysis/sensitivity.R
```

`analysis_v1_question_system.R` is an earlier analysis with separate Question and System factors. It is kept for reference.

## Main results

- **Answered questions:** 76.6% correct with MSC Drawer and 62.4% with ZAP. The odds ratio for ZAP is 0.44 (95% CI 0.28–0.67, p = 0.0002).
- **Roles and endpoint (Q1–Q4):** the difference is significant, OR 0.42, p = 0.004.
- **Vulnerability questions (Q5–Q9):** accuracy is 82.6% vs. 68.6%, but the difference is not significant in the main model (OR 0.51, p = 0.15), because the effect varies widely across participants.
