# node-oauth2-server-41213

Requirement predicted: I7. Model: `models/node-oauth2-server-41213.json`.

| Run | Release | Scenario | Outcome | Violations |
|---|---|---|---|---|
| node-oauth2-server-41213-5.2.1-conforming-1 | 5.2.1 | conforming | verifier[43] -> 200 access_token | none |
| node-oauth2-server-41213-5.2.1-conforming-2 | 5.2.1 | conforming | verifier[43] -> 200 access_token | none |
| node-oauth2-server-41213-5.2.1-conforming-3 | 5.2.1 | conforming | verifier[43] -> 200 access_token | none |
| node-oauth2-server-41213-5.2.1-conforming-4 | 5.2.1 | conforming | verifier[43] -> 200 access_token | none |
| node-oauth2-server-41213-5.2.1-conforming-5 | 5.2.1 | conforming | verifier[43] -> 200 access_token | none |
| node-oauth2-server-41213-5.2.1-attack-1 | 5.2.1 | attack | verifier[3] -> 400 invalid_grant; verifier[3] -> 200 access_token | constraint:I6, constraint:I7, constraint:I8, constraint:I9, unexpected:Error, unexpected:duplicate:TokenRequest |
| node-oauth2-server-41213-5.2.1-attack-2 | 5.2.1 | attack | verifier[3] -> 400 invalid_grant; verifier[3] -> 200 access_token | constraint:I6, constraint:I7, constraint:I8, constraint:I9, unexpected:Error, unexpected:duplicate:TokenRequest |
| node-oauth2-server-41213-5.2.1-attack-3 | 5.2.1 | attack | verifier[3] -> 400 invalid_grant; verifier[3] -> 200 access_token | constraint:I6, constraint:I7, constraint:I8, constraint:I9, unexpected:Error, unexpected:duplicate:TokenRequest |
| node-oauth2-server-41213-5.2.1-attack-4 | 5.2.1 | attack | verifier[3] -> 400 invalid_grant; verifier[3] -> 200 access_token | constraint:I6, constraint:I7, constraint:I8, constraint:I9, unexpected:Error, unexpected:duplicate:TokenRequest |
| node-oauth2-server-41213-5.2.1-attack-5 | 5.2.1 | attack | verifier[3] -> 400 invalid_grant; verifier[3] -> 200 access_token | constraint:I6, constraint:I7, constraint:I8, constraint:I9, unexpected:Error, unexpected:duplicate:TokenRequest |
| node-oauth2-server-41213-5.3.0-conforming-1 | 5.3.0 | conforming | verifier[43] -> 200 access_token | none |
| node-oauth2-server-41213-5.3.0-conforming-2 | 5.3.0 | conforming | verifier[43] -> 200 access_token | none |
| node-oauth2-server-41213-5.3.0-conforming-3 | 5.3.0 | conforming | verifier[43] -> 200 access_token | none |
| node-oauth2-server-41213-5.3.0-conforming-4 | 5.3.0 | conforming | verifier[43] -> 200 access_token | none |
| node-oauth2-server-41213-5.3.0-conforming-5 | 5.3.0 | conforming | verifier[43] -> 200 access_token | none |
| node-oauth2-server-41213-5.3.0-attack-1 | 5.3.0 | attack | verifier[3] -> 400 invalid_request; verifier[3] -> 400 invalid_grant | constraint:I6, constraint:I8, missing:T5, unexpected:Error, unexpected:duplicate:TokenRequest |
| node-oauth2-server-41213-5.3.0-attack-2 | 5.3.0 | attack | verifier[3] -> 400 invalid_request; verifier[3] -> 400 invalid_grant | constraint:I6, constraint:I8, missing:T5, unexpected:Error, unexpected:duplicate:TokenRequest |
| node-oauth2-server-41213-5.3.0-attack-3 | 5.3.0 | attack | verifier[3] -> 400 invalid_request; verifier[3] -> 400 invalid_grant | constraint:I6, constraint:I8, missing:T5, unexpected:Error, unexpected:duplicate:TokenRequest |
| node-oauth2-server-41213-5.3.0-attack-4 | 5.3.0 | attack | verifier[3] -> 400 invalid_request; verifier[3] -> 400 invalid_grant | constraint:I6, constraint:I8, missing:T5, unexpected:Error, unexpected:duplicate:TokenRequest |
| node-oauth2-server-41213-5.3.0-attack-5 | 5.3.0 | attack | verifier[3] -> 400 invalid_request; verifier[3] -> 400 invalid_grant | constraint:I6, constraint:I8, missing:T5, unexpected:Error, unexpected:duplicate:TokenRequest |

I7 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
