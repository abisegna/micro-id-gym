# Expected deviations by the rule of the checker that reports them

| Rule | Expected deviations | Needing the back channel | Reported on the browser-visible part | Also reported by the single-message baseline |
|---|---|---|---|---|
| Completeness: missing transition | 59 | 26 | 33 | 0 |
| Order preservation | 40 | 20 | 20 | 0 |
| Absence of unauthorized transitions: repeated, Error, anomalous | 42 | 30 | 12 | 0 |
| Single-event constraint (C1) | 12 | 0 | 12 | 12 |
| Cross-event constraints (C2--C6) | 72 | 40 | 32 | 0 |
| Conditional absence (C7) | 11 | 11 | 0 | 0 |
| Field checks on a single message: value, presence, location, relevance criteria | 82 | 62 | 20 | 82 |
| **All** | 318 | 189 | 129 | 94 |
