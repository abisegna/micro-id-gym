# Adversarial cases for the separation of sessions (five captures each)

| Case | Expected | Sessions | Findings | Captures with the expected findings | Events in the expected session | Events unbound (no correlator) | Events in a wrong session |
|---|---|---|---|---|---|---|---|
| three concurrent conforming logins | three sessions, no deviation | 3 | none | 5/5 | 142/150 | 8 | 0 |
| second login reuses the state of the first | one session, repeated transitions | 1 | unexpected:duplicate:AuthRequest, unexpected:duplicate:AuthResponse, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest, unexpected:duplicate:TokenResponse | 5/5 | 100/100 | 0 | 0 |
| token request replayed with a redeemed code | a repeated token request | 1 | unexpected:duplicate:TokenRequest | 5/5 | 55/55 | 0 | 0 |
| callback without state and code, two concurrent logins | the callback in the session of its login if no other session is open, otherwise unbound and reported | 2 | constraint:C3, constraint:C4, constraint:C5, constraint:C7, field:T3.code, field:T3.state / unbound:Callback | 5/5 | 94/100 | 6 | 0 |
| callback with the code of another concurrent login | C4 and C5 in the session of the callback | 2 | constraint:C4, constraint:C5 | 5/5 | 96/100 | 4 | 0 |
| two concurrent logins with the same state | one session, repeated transitions | 1 | unexpected:duplicate:AuthRequest, unexpected:duplicate:AuthResponse, unexpected:duplicate:Callback, unexpected:duplicate:TokenRequest, unexpected:duplicate:TokenResponse | 5/5 | 100/100 | 0 | 0 |
