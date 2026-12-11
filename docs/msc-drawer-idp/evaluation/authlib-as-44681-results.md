# authlib-as-44681

Requirement predicted: I1. Model: `models/authlib-as-44681.json`.

| Run | Release | Scenario | Outcome | Violations |
|---|---|---|---|---|
| authlib-as-44681-1.6.11-conforming-1 | 1.6.11 | conforming | 302 -> http://localhost:5070/cb with code | none |
| authlib-as-44681-1.6.11-conforming-2 | 1.6.11 | conforming | 302 -> http://localhost:5070/cb with code | none |
| authlib-as-44681-1.6.11-conforming-3 | 1.6.11 | conforming | 302 -> http://localhost:5070/cb with code | none |
| authlib-as-44681-1.6.11-conforming-4 | 1.6.11 | conforming | 302 -> http://localhost:5070/cb with code | none |
| authlib-as-44681-1.6.11-conforming-5 | 1.6.11 | conforming | 302 -> http://localhost:5070/cb with code | none |
| authlib-as-44681-1.6.11-attack-1 | 1.6.11 | attack | 302 -> http://evil.example/cb with error | constraint:C1, constraint:I1 |
| authlib-as-44681-1.6.11-attack-2 | 1.6.11 | attack | 302 -> http://evil.example/cb with error | constraint:C1, constraint:I1 |
| authlib-as-44681-1.6.11-attack-3 | 1.6.11 | attack | 302 -> http://evil.example/cb with error | constraint:C1, constraint:I1 |
| authlib-as-44681-1.6.11-attack-4 | 1.6.11 | attack | 302 -> http://evil.example/cb with error | constraint:C1, constraint:I1 |
| authlib-as-44681-1.6.11-attack-5 | 1.6.11 | attack | 302 -> http://evil.example/cb with error | constraint:C1, constraint:I1 |
| authlib-as-44681-1.6.12-conforming-1 | 1.6.12 | conforming | 302 -> http://localhost:5070/cb with code | none |
| authlib-as-44681-1.6.12-conforming-2 | 1.6.12 | conforming | 302 -> http://localhost:5070/cb with code | none |
| authlib-as-44681-1.6.12-conforming-3 | 1.6.12 | conforming | 302 -> http://localhost:5070/cb with code | none |
| authlib-as-44681-1.6.12-conforming-4 | 1.6.12 | conforming | 302 -> http://localhost:5070/cb with code | none |
| authlib-as-44681-1.6.12-conforming-5 | 1.6.12 | conforming | 302 -> http://localhost:5070/cb with code | none |
| authlib-as-44681-1.6.12-attack-1 | 1.6.12 | attack | 400 | constraint:C1, missing:T2, unexpected:Error |
| authlib-as-44681-1.6.12-attack-2 | 1.6.12 | attack | 400 | constraint:C1, missing:T2, unexpected:Error |
| authlib-as-44681-1.6.12-attack-3 | 1.6.12 | attack | 400 | constraint:C1, missing:T2, unexpected:Error |
| authlib-as-44681-1.6.12-attack-4 | 1.6.12 | attack | 400 | constraint:C1, missing:T2, unexpected:Error |
| authlib-as-44681-1.6.12-attack-5 | 1.6.12 | attack | 400 | constraint:C1, missing:T2, unexpected:Error |

I1 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
