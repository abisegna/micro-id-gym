# better-auth-oauth-provider-p2fr

Requirement predicted: I13. Model: `models/better-auth-oauth-provider-p2fr.json`.

| Run | Release | Scenario | Outcome | Violations |
|---|---|---|---|---|
| better-auth-oauth-provider-p2fr-1.6.11-conforming-1 | 1.6.11 | conforming | resource A at authz, A at token -> 200 access_token aud=http://localhost:5133/api | none |
| better-auth-oauth-provider-p2fr-1.6.11-conforming-2 | 1.6.11 | conforming | resource A at authz, A at token -> 200 access_token aud=http://localhost:5133/api | none |
| better-auth-oauth-provider-p2fr-1.6.11-conforming-3 | 1.6.11 | conforming | resource A at authz, A at token -> 200 access_token aud=http://localhost:5133/api | none |
| better-auth-oauth-provider-p2fr-1.6.11-conforming-4 | 1.6.11 | conforming | resource A at authz, A at token -> 200 access_token aud=http://localhost:5133/api | none |
| better-auth-oauth-provider-p2fr-1.6.11-conforming-5 | 1.6.11 | conforming | resource A at authz, A at token -> 200 access_token aud=http://localhost:5133/api | none |
| better-auth-oauth-provider-p2fr-1.6.11-attack-1 | 1.6.11 | attack | resource A at authz, B at token -> 200 access_token aud=http://localhost:5134/api | constraint:I12, constraint:I13 |
| better-auth-oauth-provider-p2fr-1.6.11-attack-2 | 1.6.11 | attack | resource A at authz, B at token -> 200 access_token aud=http://localhost:5134/api | constraint:I12, constraint:I13 |
| better-auth-oauth-provider-p2fr-1.6.11-attack-3 | 1.6.11 | attack | resource A at authz, B at token -> 200 access_token aud=http://localhost:5134/api | constraint:I12, constraint:I13 |
| better-auth-oauth-provider-p2fr-1.6.11-attack-4 | 1.6.11 | attack | resource A at authz, B at token -> 200 access_token aud=http://localhost:5134/api | constraint:I12, constraint:I13 |
| better-auth-oauth-provider-p2fr-1.6.11-attack-5 | 1.6.11 | attack | resource A at authz, B at token -> 200 access_token aud=http://localhost:5134/api | constraint:I12, constraint:I13 |
| better-auth-oauth-provider-p2fr-1.7.0-conforming-1 | 1.7.0 | conforming | resource A at authz, A at token -> 200 access_token aud=http://localhost:5133/api | none |
| better-auth-oauth-provider-p2fr-1.7.0-conforming-2 | 1.7.0 | conforming | resource A at authz, A at token -> 200 access_token aud=http://localhost:5133/api | none |
| better-auth-oauth-provider-p2fr-1.7.0-conforming-3 | 1.7.0 | conforming | resource A at authz, A at token -> 200 access_token aud=http://localhost:5133/api | none |
| better-auth-oauth-provider-p2fr-1.7.0-conforming-4 | 1.7.0 | conforming | resource A at authz, A at token -> 200 access_token aud=http://localhost:5133/api | none |
| better-auth-oauth-provider-p2fr-1.7.0-conforming-5 | 1.7.0 | conforming | resource A at authz, A at token -> 200 access_token aud=http://localhost:5133/api | none |
| better-auth-oauth-provider-p2fr-1.7.0-attack-1 | 1.7.0 | attack | resource A at authz, B at token -> 400 invalid_target | constraint:I12, missing:T5, unexpected:Error |
| better-auth-oauth-provider-p2fr-1.7.0-attack-2 | 1.7.0 | attack | resource A at authz, B at token -> 400 invalid_target | constraint:I12, missing:T5, unexpected:Error |
| better-auth-oauth-provider-p2fr-1.7.0-attack-3 | 1.7.0 | attack | resource A at authz, B at token -> 400 invalid_target | constraint:I12, missing:T5, unexpected:Error |
| better-auth-oauth-provider-p2fr-1.7.0-attack-4 | 1.7.0 | attack | resource A at authz, B at token -> 400 invalid_target | constraint:I12, missing:T5, unexpected:Error |
| better-auth-oauth-provider-p2fr-1.7.0-attack-5 | 1.7.0 | attack | resource A at authz, B at token -> 400 invalid_target | constraint:I12, missing:T5, unexpected:Error |

I13 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
