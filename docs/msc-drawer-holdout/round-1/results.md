# Holdout: manual traces annotated before the check, frozen MSC Checker a62743d

annotations.csv SHA-256: `b82be43ec287dce1b363678d69daadda376449ac2fa20689c31232e59118341f`

| Trace | Client | What was done | Expected | Reported | Match |
|---|---|---|---|---|---|
| h01 | defaults | manual login in the browser (home page then /login); annotated by reading the trace against Table 8 before the check; T1-T5 present and well formed; C1-C6 hold | none | unexpected:anomalous | NO |
| h02 | defaults | manual login in the browser (home page then /login); annotated by reading the trace against Table 8 before the check; T1-T5 present and well formed; C1-C6 hold | none | unexpected:anomalous | NO |

Alert/no-alert agreement: 0 of 2; same violated constraints (C1-C7): 2 of 2; all findings equal to the annotation: 0 of 2; findings: 0 expected and reported, 2 reported but not expected, 0 expected but not reported.

| Finding | Expected and reported | Reported only | Expected only |
|---|---|---|---|
| unexpected:anomalous | 0 | 2 | 0 |
