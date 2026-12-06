# Mutation operators applied on the wire (Keycloak 26, test Client)

24 operators and the unchanged login, 5 runs each. Reference model and MSC Checker unchanged (swap-T5-id_token: model with C8).

| Operator | Applied to | Primary deviations | Runs that report them | Further deviations reported (reactions of the parties) |
|---|---|---|---|---|
| none | - | none | 5/5 | - |
| delete-T1 | browser driver | missing:T1 | 5/5 | missing:T2, missing:T3, missing:T4, missing:T5 |
| delete-T2 | response of the IdP | missing:T2 | 5/5 | missing:T3, missing:T4, missing:T5, unexpected:Error |
| delete-T3 | browser driver | missing:T3 | 5/5 | missing:T4, missing:T5 |
| delete-T4 | request of the Client | missing:T4 | 5/5 | missing:T5, unexpected:Error |
| delete-T5 | response of the IdP | missing:T5 | 5/5 | unexpected:Error |
| replay-T3 | browser driver | unexpected:duplicate:Callback | 5/5 | unexpected:Error, unexpected:duplicate:TokenRequest |
| replay-T4 | request of the Client | unexpected:duplicate:TokenRequest | 5/5 | unexpected:Error |
| insert-error | request of the Client | unexpected:Error | 5/5 | constraint:C5, unexpected:duplicate:TokenRequest |
| insert-anomalous | request of the Client | unexpected:anomalous | 0/5 | constraint:C5, constraint:C6, field:T4.Authorization, field:T4.code, field:T4.grant_type, field:T4.redirect_uri, malformed:T4, unexpected:Error, unexpected:duplicate:TokenRequest |
| tamper-T3-state | browser driver | constraint:C3, constraint:C7 | 5/5 | - |
| tamper-T2-state | response of the IdP | constraint:C2 | 5/5 | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| tamper-T1-redirect | browser driver | constraint:C1 | 5/5 | missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error |
| tamper-T4-redirect | request of the Client | constraint:C6 | 5/5 | missing:T5, unexpected:Error |
| tamper-T3-code | browser driver | constraint:C4 | 5/5 | missing:T5, unexpected:Error |
| tamper-T4-code | request of the Client | constraint:C5 | 5/5 | missing:T5, unexpected:Error |
| tamper-T1-response_type | browser driver | value:T1.response_type | 5/5 | constraint:C3, field:T3.code, field:T3.state, malformed:T3, missing:T2, missing:T4, missing:T5, unexpected:Error |
| tamper-T5-token_type | response of the IdP | value:T5.token_type | 5/5 | - |
| tamper-T5-cache | response of the IdP | value:T5.Cache-Control | 5/5 | - |
| drop-T5-pragma | response of the IdP | field:T5.Pragma | 5/5 | - |
| drop-T1-state | browser driver | field:T1.state | 5/5 | field:T2.state, field:T3.state, missing:T4, missing:T5, unexpected:Error |
| drop-T4-authorization | request of the Client | field:T4.Authorization | 5/5 | malformed:T4, missing:T5, unexpected:Error |
| drop-T5-id_token | response of the IdP | field:T5.id_token | 5/5 | - |
| move-T4-code-query | request of the Client | location:T4.code | 5/5 | missing:T5, unexpected:Error |
| swap-T5-id_token | response of the IdP | constraint:C8 | 5/5 | - |

Unchanged logins through the same chain of proxies without alert: 5/5.
Mutated runs in which MSC Checker reports all the primary deviations: 115/120 (23 of 24 operators in at least one run, 23 in all runs).
