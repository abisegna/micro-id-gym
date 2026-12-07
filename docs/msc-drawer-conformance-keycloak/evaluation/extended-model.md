# Extended model: PKCE, iss, and the claims of the ID Token

Jar SHA-256 0dfd951162a9f9a4..., extended model SHA-256 b8a21213e33b331e...

| Prediction | Runs or traces in agreement |
|---|---|
| E1 | 5/5 |
| E2 | 10/10 |
| E3 | 5/5 |
| E4 | 25/25 |

| Trace | Scenario | Token requests (HTTP status) | Base model (C1-C7) | Extended model | As predicted |
|---|---|---|---|---|---|
| runs/ext-pkce-01/events.jsonl | pkce | 200 | none | none | yes |
| runs/ext-pkce-02/events.jsonl | pkce | 200 | none | none | yes |
| runs/ext-pkce-03/events.jsonl | pkce | 200 | none | none | yes |
| runs/ext-pkce-04/events.jsonl | pkce | 200 | none | none | yes |
| runs/ext-pkce-05/events.jsonl | pkce | 200 | none | none | yes |
| runs/ext-no-pkce-01/events.jsonl | no-pkce | 200 | none | field:T1.code_challenge, field:T1.code_challenge_method, field:T4.code_verifier | yes |
| runs/ext-no-pkce-02/events.jsonl | no-pkce | 200 | none | field:T1.code_challenge, field:T1.code_challenge_method, field:T4.code_verifier | yes |
| runs/ext-no-pkce-03/events.jsonl | no-pkce | 200 | none | field:T1.code_challenge, field:T1.code_challenge_method, field:T4.code_verifier | yes |
| runs/ext-no-pkce-04/events.jsonl | no-pkce | 200 | none | field:T1.code_challenge, field:T1.code_challenge_method, field:T4.code_verifier | yes |
| runs/ext-no-pkce-05/events.jsonl | no-pkce | 200 | none | field:T1.code_challenge, field:T1.code_challenge_method, field:T4.code_verifier | yes |
| runs/ext-wrong-verifier-01/events.jsonl | wrong-verifier | 400 | missing:T5, unexpected:Error | constraint:C14, missing:T5, unexpected:Error | yes |
| runs/ext-wrong-verifier-02/events.jsonl | wrong-verifier | 400 | missing:T5, unexpected:Error | constraint:C14, missing:T5, unexpected:Error | yes |
| runs/ext-wrong-verifier-03/events.jsonl | wrong-verifier | 400 | missing:T5, unexpected:Error | constraint:C14, missing:T5, unexpected:Error | yes |
| runs/ext-wrong-verifier-04/events.jsonl | wrong-verifier | 400 | missing:T5, unexpected:Error | constraint:C14, missing:T5, unexpected:Error | yes |
| runs/ext-wrong-verifier-05/events.jsonl | wrong-verifier | 400 | missing:T5, unexpected:Error | constraint:C14, missing:T5, unexpected:Error | yes |
| evaluation/traces/extended-model/iss-01.jsonl | iss | - | none | constraint:C10 | yes |
| evaluation/traces/extended-model/idt-iss-01.jsonl | idt-iss | - | none | constraint:C11 | yes |
| evaluation/traces/extended-model/idt-aud-01.jsonl | idt-aud | - | none | constraint:C12 | yes |
| evaluation/traces/extended-model/idt-expired-01.jsonl | idt-expired | - | none | constraint:C13 | yes |
| evaluation/traces/extended-model/challenge-01.jsonl | challenge | - | none | constraint:C14 | yes |
| evaluation/traces/extended-model/iss-02.jsonl | iss | - | none | constraint:C10 | yes |
| evaluation/traces/extended-model/idt-iss-02.jsonl | idt-iss | - | none | constraint:C11 | yes |
| evaluation/traces/extended-model/idt-aud-02.jsonl | idt-aud | - | none | constraint:C12 | yes |
| evaluation/traces/extended-model/idt-expired-02.jsonl | idt-expired | - | none | constraint:C13 | yes |
| evaluation/traces/extended-model/challenge-02.jsonl | challenge | - | none | constraint:C14 | yes |
| evaluation/traces/extended-model/iss-03.jsonl | iss | - | none | constraint:C10 | yes |
| evaluation/traces/extended-model/idt-iss-03.jsonl | idt-iss | - | none | constraint:C11 | yes |
| evaluation/traces/extended-model/idt-aud-03.jsonl | idt-aud | - | none | constraint:C12 | yes |
| evaluation/traces/extended-model/idt-expired-03.jsonl | idt-expired | - | none | constraint:C13 | yes |
| evaluation/traces/extended-model/challenge-03.jsonl | challenge | - | none | constraint:C14 | yes |
| evaluation/traces/extended-model/iss-04.jsonl | iss | - | none | constraint:C10 | yes |
| evaluation/traces/extended-model/idt-iss-04.jsonl | idt-iss | - | none | constraint:C11 | yes |
| evaluation/traces/extended-model/idt-aud-04.jsonl | idt-aud | - | none | constraint:C12 | yes |
| evaluation/traces/extended-model/idt-expired-04.jsonl | idt-expired | - | none | constraint:C13 | yes |
| evaluation/traces/extended-model/challenge-04.jsonl | challenge | - | none | constraint:C14 | yes |
| evaluation/traces/extended-model/iss-05.jsonl | iss | - | none | constraint:C10 | yes |
| evaluation/traces/extended-model/idt-iss-05.jsonl | idt-iss | - | none | constraint:C11 | yes |
| evaluation/traces/extended-model/idt-aud-05.jsonl | idt-aud | - | none | constraint:C12 | yes |
| evaluation/traces/extended-model/idt-expired-05.jsonl | idt-expired | - | none | constraint:C13 | yes |
| evaluation/traces/extended-model/challenge-05.jsonl | challenge | - | none | constraint:C14 | yes |
