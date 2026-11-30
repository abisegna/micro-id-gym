# Adversarial cases for the separation of sessions (five runs each)

| Case | Correct separation should give | Sessions | Findings | Runs as expected | Runs with findings in the wrong session |
|---|---|---|---|---|---|
| three concurrent conforming logins | three sessions, no deviation | 3 | none | 5/5 | 0/5 |
| second login reuses the state of the first | the reuse reported: both logins in one session, repeated transitions | 1 | unexpected:duplicate:AuthRequest, unexpected:duplicate:AuthResponse, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest, unexpected:duplicate:TokenResponse | 5/5 | 0/5 |
| token request replayed with a redeemed code | the replay reported as a repeated token request | 1 | unexpected:duplicate:TokenRequest | 5/5 | 0/5 |
| callback without state and code, two concurrent logins | the defect reported (missing fields); the session of the callback cannot be established | 2 | constraint:C3, constraint:C4, constraint:C7, field:T3.code, field:T3.state | 5/5 | 0/5 |
| callback with the code of another concurrent login | the injected code reported in the session of the callback (C4) | 2 | constraint:C4, constraint:C5 | 5/5 | 0/5 |
| two concurrent logins with the same state | the collision reported: both logins in one session, repeated transitions | 1 | unexpected:duplicate:AuthRequest, unexpected:duplicate:AuthResponse, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest, unexpected:duplicate:TokenResponse | 5/5 | 0/5 |
