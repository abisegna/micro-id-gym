# pocketid-28512

Requirement predicted: I1. Model: `models/pocketid-28512.json`.

| Run | Release | Scenario | Outcome | Violations |
|---|---|---|---|---|
| pocketid-28512-v2.3.0-conforming-1 | v2.3.0 | conforming | browser sent to http://rp.test:5105/cb with code | none |
| pocketid-28512-v2.3.0-conforming-2 | v2.3.0 | conforming | browser sent to http://rp.test:5105/cb with code | none |
| pocketid-28512-v2.3.0-conforming-3 | v2.3.0 | conforming | browser sent to http://rp.test:5105/cb with code | none |
| pocketid-28512-v2.3.0-conforming-4 | v2.3.0 | conforming | browser sent to http://rp.test:5105/cb with code | none |
| pocketid-28512-v2.3.0-conforming-5 | v2.3.0 | conforming | browser sent to http://rp.test:5105/cb with code | none |
| pocketid-28512-v2.3.0-attack-1 | v2.3.0 | attack | browser sent to http://rp.test@attacker/cb with code | constraint:C1, constraint:I1 |
| pocketid-28512-v2.3.0-attack-2 | v2.3.0 | attack | browser sent to http://rp.test@attacker/cb with code | constraint:C1, constraint:I1 |
| pocketid-28512-v2.3.0-attack-3 | v2.3.0 | attack | browser sent to http://rp.test@attacker/cb with code | constraint:C1, constraint:I1 |
| pocketid-28512-v2.3.0-attack-4 | v2.3.0 | attack | browser sent to http://rp.test@attacker/cb with code | constraint:C1, constraint:I1 |
| pocketid-28512-v2.3.0-attack-5 | v2.3.0 | attack | browser sent to http://rp.test@attacker/cb with code | constraint:C1, constraint:I1 |
| pocketid-28512-v2.4.0-conforming-1 | v2.4.0 | conforming | browser sent to http://rp.test:5105/cb with code | none |
| pocketid-28512-v2.4.0-conforming-2 | v2.4.0 | conforming | browser sent to http://rp.test:5105/cb with code | none |
| pocketid-28512-v2.4.0-conforming-3 | v2.4.0 | conforming | browser sent to http://rp.test:5105/cb with code | none |
| pocketid-28512-v2.4.0-conforming-4 | v2.4.0 | conforming | browser sent to http://rp.test:5105/cb with code | none |
| pocketid-28512-v2.4.0-conforming-5 | v2.4.0 | conforming | browser sent to http://rp.test:5105/cb with code | none |
| pocketid-28512-v2.4.0-attack-1 | v2.4.0 | attack | no redirect | constraint:C1, missing:T2, unexpected:Error |
| pocketid-28512-v2.4.0-attack-2 | v2.4.0 | attack | no redirect | constraint:C1, missing:T2, unexpected:Error |
| pocketid-28512-v2.4.0-attack-3 | v2.4.0 | attack | no redirect | constraint:C1, missing:T2, unexpected:Error |
| pocketid-28512-v2.4.0-attack-4 | v2.4.0 | attack | no redirect | constraint:C1, missing:T2, unexpected:Error |
| pocketid-28512-v2.4.0-attack-5 | v2.4.0 | attack | no redirect | constraint:C1, missing:T2, unexpected:Error |

I1 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
