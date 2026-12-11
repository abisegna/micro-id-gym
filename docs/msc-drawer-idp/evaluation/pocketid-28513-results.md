# pocketid-28513

Requirement predicted: I3. Model: `models/pocketid-28513.json`.

| Run | Release | Scenario | Outcome | Violations |
|---|---|---|---|---|
| pocketid-28513-v2.3.0-conforming-1 | v2.3.0 | conforming | code of client-a redeemed by client-a: 200 with tokens | none |
| pocketid-28513-v2.3.0-conforming-2 | v2.3.0 | conforming | code of client-a redeemed by client-a: 200 with tokens | none |
| pocketid-28513-v2.3.0-conforming-3 | v2.3.0 | conforming | code of client-a redeemed by client-a: 200 with tokens | none |
| pocketid-28513-v2.3.0-conforming-4 | v2.3.0 | conforming | code of client-a redeemed by client-a: 200 with tokens | none |
| pocketid-28513-v2.3.0-conforming-5 | v2.3.0 | conforming | code of client-a redeemed by client-a: 200 with tokens | none |
| pocketid-28513-v2.3.0-attack-1 | v2.3.0 | attack | code of client-a redeemed by client-b: 200 with tokens | constraint:I2, constraint:I3 |
| pocketid-28513-v2.3.0-attack-2 | v2.3.0 | attack | code of client-a redeemed by client-b: 200 with tokens | constraint:I2, constraint:I3 |
| pocketid-28513-v2.3.0-attack-3 | v2.3.0 | attack | code of client-a redeemed by client-b: 200 with tokens | constraint:I2, constraint:I3 |
| pocketid-28513-v2.3.0-attack-4 | v2.3.0 | attack | code of client-a redeemed by client-b: 200 with tokens | constraint:I2, constraint:I3 |
| pocketid-28513-v2.3.0-attack-5 | v2.3.0 | attack | code of client-a redeemed by client-b: 200 with tokens | constraint:I2, constraint:I3 |
| pocketid-28513-v2.4.0-conforming-1 | v2.4.0 | conforming | code of client-a redeemed by client-a: 200 with tokens | none |
| pocketid-28513-v2.4.0-conforming-2 | v2.4.0 | conforming | code of client-a redeemed by client-a: 200 with tokens | none |
| pocketid-28513-v2.4.0-conforming-3 | v2.4.0 | conforming | code of client-a redeemed by client-a: 200 with tokens | none |
| pocketid-28513-v2.4.0-conforming-4 | v2.4.0 | conforming | code of client-a redeemed by client-a: 200 with tokens | none |
| pocketid-28513-v2.4.0-conforming-5 | v2.4.0 | conforming | code of client-a redeemed by client-a: 200 with tokens | none |
| pocketid-28513-v2.4.0-attack-1 | v2.4.0 | attack | code of client-a redeemed by client-b: 400 ({"error":"Invalid authorization code"}) | constraint:I2, missing:T5, unexpected:Error |
| pocketid-28513-v2.4.0-attack-2 | v2.4.0 | attack | code of client-a redeemed by client-b: 400 ({"error":"Invalid authorization code"}) | constraint:I2, missing:T5, unexpected:Error |
| pocketid-28513-v2.4.0-attack-3 | v2.4.0 | attack | code of client-a redeemed by client-b: 400 ({"error":"Invalid authorization code"}) | constraint:I2, missing:T5, unexpected:Error |
| pocketid-28513-v2.4.0-attack-4 | v2.4.0 | attack | code of client-a redeemed by client-b: 400 ({"error":"Invalid authorization code"}) | constraint:I2, missing:T5, unexpected:Error |
| pocketid-28513-v2.4.0-attack-5 | v2.4.0 | attack | code of client-a redeemed by client-b: 400 ({"error":"Invalid authorization code"}) | constraint:I2, missing:T5, unexpected:Error |

I3 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
