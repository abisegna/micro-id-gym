# mattermost-keycloak

## Prediction (recorded 2026-12-11 12:30 UTC, before the runs)
- attack, both releases: the callback carries a `state` different from the one of the authorization request
  (state.email changed) -> C3 violated in 11.0.3 and 11.0.4.
- only 11.0.3 accepts the callback and sends the token request -> C7 (absentIfViolated, T4 after C3) violated on
  11.0.3 only; 11.0.4 rejects the callback (400, no code-to-token at Keycloak).
- requirement: C7; expected affected 5/5, fixed 0/5. Conforming runs: the authorization request has no nonce
  (strict field T1.nonce may be flagged).

## Results

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 11.0.3 | conforming | 1 | CODE_TO_TOKEN | logged in as carol@mm.test (auth_service=openid) | field:T1.nonce, field:T4.Authorization | none |
| 11.0.3 | attack | 1 | CODE_TO_TOKEN | TAKEOVER victim account bound to mm-att-b (callback 307) | constraint:C3, constraint:C7, field:T1.nonce, field:T4.Authorization | constraint:C3, constraint:C7 |
| 11.0.4 | conforming | 1 | CODE_TO_TOKEN | logged in as carol@mm.test (auth_service=openid) | field:T1.nonce, field:T4.Authorization | none |
| 11.0.4 | attack | 1 | none | no takeover (callback 400, victim auth_service='') | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error |

strict: C7 in affected attack runs 1/5, in fixed attack runs 0/5; flagged conforming runs 2

relaxed: C7 in affected attack runs 1/5, in fixed attack runs 0/5; flagged conforming runs 0

## Results

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 11.0.3 | conforming | 5 | CODE_TO_TOKEN | logged in as carol@mm.test (auth_service=openid) | field:T1.nonce, field:T4.Authorization | none |
| 11.0.3 | attack | 5 | CODE_TO_TOKEN | TAKEOVER victim account bound to mm-att-b (callback 307) | constraint:C3, constraint:C7, field:T1.nonce, field:T4.Authorization | constraint:C3, constraint:C7 |
| 11.0.4 | conforming | 5 | CODE_TO_TOKEN | logged in as carol@mm.test (auth_service=openid) | field:T1.nonce, field:T4.Authorization | none |
| 11.0.4 | attack | 5 | none | no takeover (callback 400, victim auth_service='') | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error |

strict: C7 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 10

relaxed: C7 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
