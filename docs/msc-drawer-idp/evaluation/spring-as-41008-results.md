# spring-as-41008

Requirement predicted: I1. Model: `models/spring-as-41008.json`.

| Run | Release | Scenario | Outcome | Violations |
|---|---|---|---|---|
| spring-as-41008-1.5.7-conforming-1 | 1.5.7 | conforming | 302 -> http://localhost:5141/cb with code | none |
| spring-as-41008-1.5.7-conforming-2 | 1.5.7 | conforming | 302 -> http://localhost:5141/cb with code | none |
| spring-as-41008-1.5.7-conforming-3 | 1.5.7 | conforming | 302 -> http://localhost:5141/cb with code | none |
| spring-as-41008-1.5.7-conforming-4 | 1.5.7 | conforming | 302 -> http://localhost:5141/cb with code | none |
| spring-as-41008-1.5.7-conforming-5 | 1.5.7 | conforming | 302 -> http://localhost:5141/cb with code | none |
| spring-as-41008-1.5.7-attack-1 | 1.5.7 | attack | 302 -> http://evil.example/cb with error | constraint:C1, constraint:I1 |
| spring-as-41008-1.5.7-attack-2 | 1.5.7 | attack | 302 -> http://evil.example/cb with error | constraint:C1, constraint:I1 |
| spring-as-41008-1.5.7-attack-3 | 1.5.7 | attack | 302 -> http://evil.example/cb with error | constraint:C1, constraint:I1 |
| spring-as-41008-1.5.7-attack-4 | 1.5.7 | attack | 302 -> http://evil.example/cb with error | constraint:C1, constraint:I1 |
| spring-as-41008-1.5.7-attack-5 | 1.5.7 | attack | 302 -> http://evil.example/cb with error | constraint:C1, constraint:I1 |
| spring-as-41008-1.5.8-conforming-1 | 1.5.8 | conforming | 302 -> http://localhost:5141/cb with code | none |
| spring-as-41008-1.5.8-conforming-2 | 1.5.8 | conforming | 302 -> http://localhost:5141/cb with code | none |
| spring-as-41008-1.5.8-conforming-3 | 1.5.8 | conforming | 302 -> http://localhost:5141/cb with code | none |
| spring-as-41008-1.5.8-conforming-4 | 1.5.8 | conforming | 302 -> http://localhost:5141/cb with code | none |
| spring-as-41008-1.5.8-conforming-5 | 1.5.8 | conforming | 302 -> http://localhost:5141/cb with code | none |
| spring-as-41008-1.5.8-attack-1 | 1.5.8 | attack | 302 -> http://localhost:5140/login (then 200 at http://localhost:5140/login) | constraint:C1, missing:T2 |
| spring-as-41008-1.5.8-attack-2 | 1.5.8 | attack | 302 -> http://localhost:5140/login (then 200 at http://localhost:5140/login) | constraint:C1, missing:T2 |
| spring-as-41008-1.5.8-attack-3 | 1.5.8 | attack | 302 -> http://localhost:5140/login (then 200 at http://localhost:5140/login) | constraint:C1, missing:T2 |
| spring-as-41008-1.5.8-attack-4 | 1.5.8 | attack | 302 -> http://localhost:5140/login (then 200 at http://localhost:5140/login) | constraint:C1, missing:T2 |
| spring-as-41008-1.5.8-attack-5 | 1.5.8 | attack | 302 -> http://localhost:5140/login (then 200 at http://localhost:5140/login) | constraint:C1, missing:T2 |

I1 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
