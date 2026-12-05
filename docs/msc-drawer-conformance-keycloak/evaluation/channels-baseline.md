# Browser-only capture and single-message baseline

For each group of traces: number of traces in which every expected deviation is reported (for conforming runs: no deviation reported), by MSC Checker on the full trace, by the same checker on the browser-visible part of the trace with the browser-visible model, and by the single-message baseline on the full trace.

| Traces | n | Expected deviations | MSC Checker, full trace | MSC Checker, browser only | Single-message baseline |
|---|---|---|---|---|---|
| conforming runs | 10 | none | 10 | 10 | 10 |
| delete-T1 | 10 | missing:T1 | 10 | 10 | 0 |
| delete-T2 | 10 | missing:T2 | 10 | 10 | 0 |
| delete-T3 | 10 | missing:T3 | 10 | 10 | 0 |
| delete-T4 | 10 | missing:T4 | 10 | 0 | 0 |
| delete-T5 | 10 | missing:T5 | 10 | 0 | 0 |
| swap-T1-T2 | 10 | order:T1<T2 | 10 | 10 | 0 |
| swap-T2-T3 | 10 | order:T2<T3 | 10 | 10 | 0 |
| swap-T3-T4 | 10 | order:T3<T4 | 10 | 0 | 0 |
| swap-T4-T5 | 10 | order:T4<T5 | 10 | 0 | 0 |
| replay-T3 | 10 | unexpected:duplicate:Callback | 10 | 10 | 0 |
| replay-T4 | 10 | unexpected:duplicate:TokenRequest | 10 | 0 | 0 |
| insert-error | 10 | unexpected:Error | 10 | 0 | 0 |
| insert-anomalous | 10 | unexpected:anomalous | 10 | 0 | 0 |
| tamper-T3-state | 10 | constraint:C3, constraint:C7 | 10 | 0 | 0 |
| tamper-T2-state | 10 | constraint:C2 | 10 | 10 | 0 |
| tamper-T1-redirect | 10 | constraint:C1, constraint:C6 | 10 | 0 | 0 |
| tamper-T4-redirect | 10 | constraint:C6 | 10 | 0 | 0 |
| tamper-T3-code | 10 | constraint:C4, constraint:C5 | 10 | 0 | 0 |
| tamper-T4-code | 10 | constraint:C5 | 10 | 0 | 0 |
| tamper-T1-response_type | 10 | value:T1.response_type | 10 | 10 | 10 |
| tamper-T5-token_type | 10 | value:T5.token_type | 10 | 0 | 10 |
| tamper-T5-cache | 10 | value:T5.Cache-Control | 10 | 0 | 10 |
| drop-T5-pragma | 10 | field:T5.Pragma | 10 | 0 | 10 |
| drop-T1-state | 10 | field:T1.state | 10 | 10 | 10 |
| drop-T4-authorization | 10 | field:T4.Authorization | 10 | 0 | 10 |
| drop-T5-id_token | 10 | field:T5.id_token | 10 | 0 | 10 |
| move-T4-code-query | 10 | location:T4.code | 10 | 0 | 10 |
| limit: two-logins | 10 | none | 10 | 10 | 10 |
| limit: reload-auth | 10 | none | 10 | 10 | 10 |
| limit: idtoken-nonce | 10 | nonce-mismatch | 0 | 0 | 0 |
| live: conforming | 1 | none | 1 | 1 | 1 |
| live: state-checked | 1 | constraint:C3, missing:T4, missing:T5, unexpected:Error | 1 | 0 | 0 |
| live: csrf | 1 | constraint:C3, constraint:C7 | 1 | 0 | 0 |
| live: redirect-strict | 1 | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | 1 | 0 | 0 |
| live: redirect-lax | 1 | constraint:C1, missing:T3, missing:T4, missing:T5 | 1 | 0 | 0 |
| live: client-secret-post | 1 | field:T4.Authorization, malformed:T4 | 1 | 0 | 1 |
| **All** | 316 | | 306 | 121 | 112 |

## Deviation level

- Expected deviations of the profile: 318; needing evidence from the back channel (back channel only, or relating both channels): 189.
- Coverage controls inside the ID Token (not deviations of the profile; neither check decodes the token): 10.

| | MSC Checker, full trace | MSC Checker, browser only | Single-message baseline |
|---|---|---|---|
| Expected deviations reported (of 318) | 318 | 129 | 94 |
| Traces without expected deviations with an alert: in-profile runs (of 11) | 0 | 0 | 0 |
| Traces without expected deviations with an alert: legitimate repetitions outside the linear profile: two logins, reloaded login (of 20) | 0 | 0 | 0 |

## Ledger of the expected deviations by the evidence they need

| Evidence needed | Expected | MSC Checker, whole trace | MSC Checker, browser only | Single-message baseline |
|---|---|---|---|---|
| browser only | 129 | 129 | 129 | 32 |
| back channel only | 128 | 128 | 0 | 62 |
| both channels | 61 | 61 | 0 | 0 |
| **All expected deviations of the profile** | 318 | 318 | 129 | 94 |
| Coverage control: inside the ID Token (neither check decodes it) (not a deviation of the profile) | 10 | 0 | 0 | 0 |
