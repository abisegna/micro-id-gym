# medplum-as-53728

Requirement predicted: I1. Model: `models/medplum-as-53728.json`.

| Run | Release | Scenario | Outcome | Violations |
|---|---|---|---|---|
| medplum-as-53728-5.1.5-conforming-1 | 5.1.5 | conforming | 302 -> http://app.medplum-client.test/ with code | none |
| medplum-as-53728-5.1.5-conforming-2 | 5.1.5 | conforming | 302 -> http://app.medplum-client.test/ with code | none |
| medplum-as-53728-5.1.5-conforming-3 | 5.1.5 | conforming | 302 -> http://app.medplum-client.test/ with code | none |
| medplum-as-53728-5.1.5-conforming-4 | 5.1.5 | conforming | 302 -> http://app.medplum-client.test/ with code | none |
| medplum-as-53728-5.1.5-conforming-5 | 5.1.5 | conforming | 302 -> http://app.medplum-client.test/ with code | none |
| medplum-as-53728-5.1.5-attack-1 | 5.1.5 | attack | 302 -> http://app.medplum-client.test.attacker.example/cb with code | constraint:I1, missing:T1 |
| medplum-as-53728-5.1.5-attack-2 | 5.1.5 | attack | 302 -> http://app.medplum-client.test.attacker.example/cb with code | constraint:I1, missing:T1 |
| medplum-as-53728-5.1.5-attack-3 | 5.1.5 | attack | 302 -> http://app.medplum-client.test.attacker.example/cb with code | constraint:I1, missing:T1 |
| medplum-as-53728-5.1.5-attack-4 | 5.1.5 | attack | 302 -> http://app.medplum-client.test.attacker.example/cb with code | constraint:I1, missing:T1 |
| medplum-as-53728-5.1.5-attack-5 | 5.1.5 | attack | 302 -> http://app.medplum-client.test.attacker.example/cb with code | constraint:I1, missing:T1 |
| medplum-as-53728-5.1.6-conforming-1 | 5.1.6 | conforming | 302 -> http://app.medplum-client.test/ with code | none |
| medplum-as-53728-5.1.6-conforming-2 | 5.1.6 | conforming | 302 -> http://app.medplum-client.test/ with code | none |
| medplum-as-53728-5.1.6-conforming-3 | 5.1.6 | conforming | 302 -> http://app.medplum-client.test/ with code | none |
| medplum-as-53728-5.1.6-conforming-4 | 5.1.6 | conforming | 302 -> http://app.medplum-client.test/ with code | none |
| medplum-as-53728-5.1.6-conforming-5 | 5.1.6 | conforming | 302 -> http://app.medplum-client.test/ with code | none |
| medplum-as-53728-5.1.6-attack-1 | 5.1.6 | attack | 400 | missing:T1, missing:T2, unexpected:Error |
| medplum-as-53728-5.1.6-attack-2 | 5.1.6 | attack | 400 | missing:T1, missing:T2, unexpected:Error |
| medplum-as-53728-5.1.6-attack-3 | 5.1.6 | attack | 400 | missing:T1, missing:T2, unexpected:Error |
| medplum-as-53728-5.1.6-attack-4 | 5.1.6 | attack | 400 | missing:T1, missing:T2, unexpected:Error |
| medplum-as-53728-5.1.6-attack-5 | 5.1.6 | attack | 400 | missing:T1, missing:T2, unexpected:Error |

I1 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
