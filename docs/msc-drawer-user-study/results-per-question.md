# Correct answers per question and session durations

Counts from `data/answers.csv` and `data/sessions.csv` (correct/answered). Questions 1–4 ask for the AS, the Client,
the Resource Server, and the authorization endpoint; questions 5–9 for the evidence of the vulnerability.

| Question | S1 (`redirect_uri`) MSC Drawer | S1 ZAP | S2 (`state`) MSC Drawer | S2 ZAP |
|---|---|---|---|---|
| 1 AS | 18/21 | 14/20 | 13/17 | 5/22 |
| 2 Client | 19/21 | 13/20 | 7/17 | 18/22 |
| 3 Resource Server | 10/21 | 7/20 | 5/17 | 1/22 |
| 4 Authorization endpoint | 16/21 | 15/20 | 17/17 | 19/22 |
| 5 Vulnerable? | 18/21 | 17/20 | 10/17 | 14/22 |
| 6 Parameter value | 21/21 | 15/20 | 16/17 | 14/22 |
| 7 Message | 20/21 | 13/20 | 12/17 | 18/22 |
| 8 Type | 20/21 | 11/20 | 15/17 | 17/22 |
| 9 Expected or injected value | 11/21 | 11/20 | 14/17 | 14/22 |
| All | 153/189 | 116/180 | 109/153 | 120/198 |

## Session duration

Each lab was planned to last at most 30 minutes; the limit was not enforced. The lab form asked for the start time; the duration is the time from it to the
submission of the form (80 completed sessions; `analysis/sensitivity.R`, output in `analysis/sensitivity_output.txt`).

| | Sessions | Median (min) | Interquartile range (min) | Range (min) |
|---|---|---|---|---|
| MSC Drawer | 38 | 10.5 | 7.75–16 | 6–37 |
| ZAP | 42 | 14 | 11.75–19 | 5–28 |

Linear mixed model on log(duration) with Tool, Lab, and System and a random intercept per participant: ratio ZAP/MSC
Drawer 1.19 (95% CI [1.04, 1.35]). Among the 38 participants who completed both labs, 24 took longer with ZAP and 14
shorter (Wilcoxon signed-rank test, p = 0.13).
