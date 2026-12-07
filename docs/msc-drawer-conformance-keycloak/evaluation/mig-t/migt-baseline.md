# MIG-T passive suite (oidc-profile-suite.json) on recorded traces

## By group

Traces in which every expected deviation is reported (for traces without expected deviations: no deviation reported), and traces with a code reported that is not expected.

| Traces | n | Expected deviations | All expected reported | With a code not expected |
|---|---|---|---|---|
| conforming runs | 10 | none | 10 | 0 |
| delete-T1 | 10 | missing:T1 | 0 | 0 |
| delete-T2 | 10 | missing:T2 | 0 | 0 |
| delete-T3 | 10 | missing:T3 | 0 | 0 |
| delete-T4 | 10 | missing:T4 | 0 | 0 |
| delete-T5 | 10 | missing:T5 | 0 | 0 |
| swap-T1-T2 | 10 | order:T1<T2 | 0 | 0 |
| swap-T2-T3 | 10 | order:T2<T3 | 0 | 0 |
| swap-T3-T4 | 10 | order:T3<T4 | 0 | 0 |
| swap-T4-T5 | 10 | order:T4<T5 | 0 | 0 |
| replay-T3 | 10 | unexpected:duplicate:Callback | 0 | 0 |
| replay-T4 | 10 | unexpected:duplicate:TokenRequest | 0 | 0 |
| insert-error | 10 | unexpected:Error | 0 | 0 |
| insert-anomalous | 10 | unexpected:anomalous | 0 | 0 |
| tamper-T3-state | 10 | constraint:C3, constraint:C7 | 0 | 0 |
| tamper-T2-state | 10 | constraint:C2 | 10 | 0 |
| tamper-T1-redirect | 10 | constraint:C1, constraint:C6 | 10 | 0 |
| tamper-T4-redirect | 10 | constraint:C6 | 10 | 0 |
| tamper-T3-code | 10 | constraint:C4, constraint:C5 | 10 | 0 |
| tamper-T4-code | 10 | constraint:C5 | 10 | 0 |
| tamper-T1-response_type | 10 | value:T1.response_type | 10 | 0 |
| tamper-T5-token_type | 10 | value:T5.token_type | 10 | 0 |
| tamper-T5-cache | 10 | value:T5.Cache-Control | 10 | 0 |
| drop-T5-pragma | 10 | field:T5.Pragma | 10 | 0 |
| drop-T1-state | 10 | field:T1.state | 10 | 10 |
| drop-T4-authorization | 10 | field:T4.Authorization | 10 | 0 |
| drop-T5-id_token | 10 | field:T5.id_token | 10 | 0 |
| move-T4-code-query | 10 | location:T4.code | 10 | 10 |
| limit: two-logins | 10 | none | 10 | 0 |
| limit: reload-auth | 10 | none | 10 | 0 |
| limit: idtoken-nonce | 10 | nonce-mismatch | 0 | 0 |
| live: conforming | 1 | none | 1 | 0 |
| live: state-checked | 1 | constraint:C3, missing:T4, missing:T5, unexpected:Error | 0 | 0 |
| live: csrf | 1 | constraint:C3, constraint:C7 | 0 | 0 |
| live: redirect-strict | 1 | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | 0 | 0 |
| live: redirect-lax | 1 | constraint:C1, missing:T3, missing:T4, missing:T5 | 0 | 0 |
| live: client-secret-post | 1 | field:T4.Authorization, malformed:T4 | 0 | 0 |
| **All** | 316 | | 161 | 20 |

## Expected deviations reported, by the evidence they need

| Evidence needed | Expected | Reported by the MIG-T suite |
|---|---|---|
| browser only | 129 | 64 |
| back channel only | 128 | 61 |
| both channels | 61 | 40 |
| **All expected deviations of the profile** | 318 | 165 |
| Coverage control: inside the ID Token (neither check decodes it) (not a deviation of the profile) | 10 | 0 |

## Alerts on traces without expected deviations

| Traces | n | With an alert |
|---|---|---|
| in-profile runs | 11 | 0 |
| legitimate repetitions outside the linear profile: two logins, reloaded login | 20 | 0 |

## Codes reported but not expected (all scored traces)

- constraint:C2: 10 traces
- constraint:C3: 10 traces
- constraint:C5: 10 traces
- field:T4.code: 10 traces
