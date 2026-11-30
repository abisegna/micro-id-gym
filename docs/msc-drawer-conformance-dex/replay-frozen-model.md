# Replay of the saved Dex runs with the model of model.sha256

Model SHA-256 3ab25f57849b92b28361d477de39b0334058330a711b5ed8f0eadbeaf2c43bbd (verified against model.sha256). The runs are not repeated; their saved events are checked again.

| Run | Expected | Replayed | Recorded at the time of the runs | Replayed = expected | Replayed = recorded |
|---|---|---|---|---|---|
| client-secret-post-1 | field:T4.Authorization, malformed:T4 | field:T4.Authorization, malformed:T4 | field:T4.Authorization, malformed:T4 | yes | yes |
| client-secret-post-2 | field:T4.Authorization, malformed:T4 | field:T4.Authorization, malformed:T4 | field:T4.Authorization, malformed:T4 | yes | yes |
| client-secret-post-3 | field:T4.Authorization, malformed:T4 | field:T4.Authorization, malformed:T4 | field:T4.Authorization, malformed:T4 | yes | yes |
| client-secret-post-4 | field:T4.Authorization, malformed:T4 | field:T4.Authorization, malformed:T4 | field:T4.Authorization, malformed:T4 | yes | yes |
| client-secret-post-5 | field:T4.Authorization, malformed:T4 | field:T4.Authorization, malformed:T4 | field:T4.Authorization, malformed:T4 | yes | yes |
| conforming-1 | none | none | none | yes | yes |
| conforming-2 | none | none | none | yes | yes |
| conforming-3 | none | none | none | yes | yes |
| conforming-4 | none | none | none | yes | yes |
| conforming-5 | none | none | none | yes | yes |
| csrf-1 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | yes | yes |
| csrf-2 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | yes | yes |
| csrf-3 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | yes | yes |
| csrf-4 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | yes | yes |
| csrf-5 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | constraint:C3, constraint:C7 | yes | yes |
| redirect-strict-1 | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | yes | yes |
| redirect-strict-2 | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | yes | yes |
| redirect-strict-3 | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | yes | yes |
| redirect-strict-4 | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | yes | yes |
| redirect-strict-5 | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | yes | yes |
| state-checked-1 | constraint:C3, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes | yes |
| state-checked-2 | constraint:C3, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes | yes |
| state-checked-3 | constraint:C3, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes | yes |
| state-checked-4 | constraint:C3, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes | yes |
| state-checked-5 | constraint:C3, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes | yes |

Replayed deviations equal to the expected ones in 25 of 25 runs, and to those recorded at the time of the runs in 25 of 25.
