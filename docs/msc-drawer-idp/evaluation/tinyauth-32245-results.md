# tinyauth-32245

Requirement predicted: I3. Model: `models/tinyauth-32245.json`.

| Run | Release | Scenario | Outcome | Violations |
|---|---|---|---|---|
| tinyauth-32245-v5.0.2-conforming-1 | v5.0.2 | conforming | token request by msc-client-a: 200 with access_token | none |
| tinyauth-32245-v5.0.2-conforming-2 | v5.0.2 | conforming | token request by msc-client-a: 200 with access_token | none |
| tinyauth-32245-v5.0.2-conforming-3 | v5.0.2 | conforming | token request by msc-client-a: 200 with access_token | none |
| tinyauth-32245-v5.0.2-conforming-4 | v5.0.2 | conforming | token request by msc-client-a: 200 with access_token | none |
| tinyauth-32245-v5.0.2-conforming-5 | v5.0.2 | conforming | token request by msc-client-a: 200 with access_token | none |
| tinyauth-32245-v5.0.2-attack-1 | v5.0.2 | attack | token request by msc-client-b: 200 with access_token | constraint:I2, constraint:I3 |
| tinyauth-32245-v5.0.2-attack-2 | v5.0.2 | attack | token request by msc-client-b: 200 with access_token | constraint:I2, constraint:I3 |
| tinyauth-32245-v5.0.2-attack-3 | v5.0.2 | attack | token request by msc-client-b: 200 with access_token | constraint:I2, constraint:I3 |
| tinyauth-32245-v5.0.2-attack-4 | v5.0.2 | attack | token request by msc-client-b: 200 with access_token | constraint:I2, constraint:I3 |
| tinyauth-32245-v5.0.2-attack-5 | v5.0.2 | attack | token request by msc-client-b: 200 with access_token | constraint:I2, constraint:I3 |
| tinyauth-32245-v5.0.3-conforming-1 | v5.0.3 | conforming | token request by msc-client-a: 200 with access_token | none |
| tinyauth-32245-v5.0.3-conforming-2 | v5.0.3 | conforming | token request by msc-client-a: 200 with access_token | none |
| tinyauth-32245-v5.0.3-conforming-3 | v5.0.3 | conforming | token request by msc-client-a: 200 with access_token | none |
| tinyauth-32245-v5.0.3-conforming-4 | v5.0.3 | conforming | token request by msc-client-a: 200 with access_token | none |
| tinyauth-32245-v5.0.3-conforming-5 | v5.0.3 | conforming | token request by msc-client-a: 200 with access_token | none |
| tinyauth-32245-v5.0.3-attack-1 | v5.0.3 | attack | token request by msc-client-b: 400 error=invalid_client | constraint:I2, missing:T5, unexpected:Error |
| tinyauth-32245-v5.0.3-attack-2 | v5.0.3 | attack | token request by msc-client-b: 400 error=invalid_client | constraint:I2, missing:T5, unexpected:Error |
| tinyauth-32245-v5.0.3-attack-3 | v5.0.3 | attack | token request by msc-client-b: 400 error=invalid_client | constraint:I2, missing:T5, unexpected:Error |
| tinyauth-32245-v5.0.3-attack-4 | v5.0.3 | attack | token request by msc-client-b: 400 error=invalid_client | constraint:I2, missing:T5, unexpected:Error |
| tinyauth-32245-v5.0.3-attack-5 | v5.0.3 | attack | token request by msc-client-b: 400 error=invalid_client | constraint:I2, missing:T5, unexpected:Error |

I3 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
