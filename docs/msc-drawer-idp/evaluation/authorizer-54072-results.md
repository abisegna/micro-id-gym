# authorizer-54072

Requirement predicted: I1. Model: `models/authorizer-54072.json`.

| Run | Release | Scenario | Outcome | Violations |
|---|---|---|---|---|
| authorizer-54072-2.0.1-conforming-1 | 2.0.1 | conforming | 302 -> http://localhost:5114/cb with access_token with id_token | none |
| authorizer-54072-2.0.1-conforming-2 | 2.0.1 | conforming | 302 -> http://localhost:5114/cb with access_token with id_token | none |
| authorizer-54072-2.0.1-conforming-3 | 2.0.1 | conforming | 302 -> http://localhost:5114/cb with access_token with id_token | none |
| authorizer-54072-2.0.1-conforming-4 | 2.0.1 | conforming | 302 -> http://localhost:5114/cb with access_token with id_token | none |
| authorizer-54072-2.0.1-conforming-5 | 2.0.1 | conforming | 302 -> http://localhost:5114/cb with access_token with id_token | none |
| authorizer-54072-2.0.1-attack-1 | 2.0.1 | attack | 302 -> http://evil.example/steal with access_token with id_token | constraint:C1, constraint:I1 |
| authorizer-54072-2.0.1-attack-2 | 2.0.1 | attack | 302 -> http://evil.example/steal with access_token with id_token | constraint:C1, constraint:I1 |
| authorizer-54072-2.0.1-attack-3 | 2.0.1 | attack | 302 -> http://evil.example/steal with access_token with id_token | constraint:C1, constraint:I1 |
| authorizer-54072-2.0.1-attack-4 | 2.0.1 | attack | 302 -> http://evil.example/steal with access_token with id_token | constraint:C1, constraint:I1 |
| authorizer-54072-2.0.1-attack-5 | 2.0.1 | attack | 302 -> http://evil.example/steal with access_token with id_token | constraint:C1, constraint:I1 |
| authorizer-54072-2.1.0-conforming-1 | 2.1.0 | conforming | 302 -> http://localhost:5114/cb with access_token with id_token | none |
| authorizer-54072-2.1.0-conforming-2 | 2.1.0 | conforming | 302 -> http://localhost:5114/cb with access_token with id_token | none |
| authorizer-54072-2.1.0-conforming-3 | 2.1.0 | conforming | 302 -> http://localhost:5114/cb with access_token with id_token | none |
| authorizer-54072-2.1.0-conforming-4 | 2.1.0 | conforming | 302 -> http://localhost:5114/cb with access_token with id_token | none |
| authorizer-54072-2.1.0-conforming-5 | 2.1.0 | conforming | 302 -> http://localhost:5114/cb with access_token with id_token | none |
| authorizer-54072-2.1.0-attack-1 | 2.1.0 | attack | 400 | constraint:C1, missing:T2, unexpected:Error |
| authorizer-54072-2.1.0-attack-2 | 2.1.0 | attack | 400 | constraint:C1, missing:T2, unexpected:Error |
| authorizer-54072-2.1.0-attack-3 | 2.1.0 | attack | 400 | constraint:C1, missing:T2, unexpected:Error |
| authorizer-54072-2.1.0-attack-4 | 2.1.0 | attack | 400 | constraint:C1, missing:T2, unexpected:Error |
| authorizer-54072-2.1.0-attack-5 | 2.1.0 | attack | 400 | constraint:C1, missing:T2, unexpected:Error |

I1 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
