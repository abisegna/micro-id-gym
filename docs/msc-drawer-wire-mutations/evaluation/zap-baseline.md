# Passive scanner of OWASP ZAP 2.11.1 on the logins of wire_eval.py

33 passive scan rules enabled, no active scan. Alert types (name, path) in the five unchanged logins: 17.

| Alert in the unchanged logins | Risk | Path |
|---|---|---|
| Absence of Anti-CSRF Tokens | Low | /realms/msc-study/protocol/openid-connect/auth |
| Authentication Credentials Captured | High | /realms/msc-study/protocol/openid-connect/token |
| CSP: Wildcard Directive | Medium | /realms/msc-study/protocol/openid-connect/auth |
| Cookie No HttpOnly Flag | Low | /realms/msc-study/login-actions/authenticate |
| Cookie No HttpOnly Flag | Low | /realms/msc-study/protocol/openid-connect/auth |
| Cookie with SameSite Attribute None | Low | /realms/msc-study/login-actions/authenticate |
| Cookie with SameSite Attribute None | Low | /realms/msc-study/protocol/openid-connect/auth |
| Cookie without SameSite Attribute | Low | /login |
| Cookie without SameSite Attribute | Low | /realms/msc-study/login-actions/authenticate |
| Information Disclosure - Sensitive Information in URL | Informational | /cb |
| Information Disclosure - Sensitive Information in URL | Informational | /realms/msc-study/login-actions/authenticate |
| Information Disclosure - Suspicious Comments | Informational | /realms/msc-study/protocol/openid-connect/auth |
| Loosely Scoped Cookie | Informational | /login |
| Loosely Scoped Cookie | Informational | /realms/msc-study/login-actions/authenticate |
| Loosely Scoped Cookie | Informational | /realms/msc-study/protocol/openid-connect/auth |
| X-Content-Type-Options Header Missing | Low | /cb |
| X-Frame-Options Header Not Set | Medium | /cb |

| Operator | Messages seen by ZAP | Alert types | Alert types not raised by the unchanged logins |
|---|---|---|---|
| delete-T1 | 2 | 2 | none |
| delete-T2 | 10 | 9 | none |
| delete-T3 | 10 | 13 | none |
| delete-T4 | 11 | 14 | none |
| delete-T5 | 12 | 15 | none |
| replay-T3 | 14 | 17 | none |
| replay-T4 | 13 | 17 | none |
| insert-error | 13 | 17 | none |
| insert-anomalous | 13 | 17 | none |
| tamper-T3-state | 12 | 17 | none |
| tamper-T2-state | 11 | 14 | none |
| tamper-T1-redirect | 8 | 4 | none |
| tamper-T4-redirect | 12 | 15 | none |
| tamper-T3-code | 12 | 15 | none |
| tamper-T4-code | 12 | 15 | none |
| tamper-T1-response_type | 9 | 2 | none |
| tamper-T5-token_type | 12 | 17 | none |
| tamper-T5-cache | 12 | 17 | none |
| drop-T5-pragma | 12 | 17 | none |
| drop-T1-state | 11 | 14 | none |
| drop-T4-authorization | 12 | 15 | Timestamp Disclosure - Unix (/realms/msc-study/login-actions/authenticate) |
| drop-T5-id_token | 12 | 17 | none |
| move-T4-code-query | 12 | 16 | Timestamp Disclosure - Unix (/realms/msc-study/login-actions/authenticate) |
| swap-T5-id_token | 12 | 17 | none |

Operators with at least one alert not raised by the unchanged logins: 2/24.
