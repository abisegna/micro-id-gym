# Passive scanner of OWASP ZAP 2.17.1 on the logins of wire_eval.py

62 passive scan rules enabled, no active scan. Alert types (name, path) in the five unchanged logins: 23.

| Alert in the unchanged logins | Risk | Path |
|---|---|---|
| Absence of Anti-CSRF Tokens | Medium | /realms/msc-study/protocol/openid-connect/auth |
| Authentication Credentials Captured | High | /realms/msc-study/protocol/openid-connect/token |
| Authentication Request Identified | Informational | /realms/msc-study/login-actions/authenticate |
| CSP: Failure to Define Directive with No Fallback | Medium | /realms/msc-study/protocol/openid-connect/auth |
| CSP: Wildcard Directive | Medium | /realms/msc-study/protocol/openid-connect/auth |
| CSP: script-src unsafe-inline | Medium | /realms/msc-study/protocol/openid-connect/auth |
| CSP: style-src unsafe-inline | Medium | /realms/msc-study/protocol/openid-connect/auth |
| Content Security Policy (CSP) Header Not Set | Medium | /cb |
| Cookie No HttpOnly Flag | Low | /realms/msc-study/login-actions/authenticate |
| Cookie No HttpOnly Flag | Low | /realms/msc-study/protocol/openid-connect/auth |
| Cookie with SameSite Attribute None | Low | /realms/msc-study/login-actions/authenticate |
| Cookie with SameSite Attribute None | Low | /realms/msc-study/protocol/openid-connect/auth |
| Cookie without SameSite Attribute | Low | /login |
| Information Disclosure - Sensitive Information in URL | Informational | /cb |
| Information Disclosure - Sensitive Information in URL | Informational | /realms/msc-study/login-actions/authenticate |
| Missing Anti-clickjacking Header | Medium | /cb |
| Modern Web Application | Informational | /realms/msc-study/protocol/openid-connect/auth |
| Server Leaks Version Information via "Server" HTTP Response Header Field | Low | /cb |
| Server Leaks Version Information via "Server" HTTP Response Header Field | Low | /login |
| Session Management Response Identified | Informational | /login |
| Session Management Response Identified | Informational | /realms/msc-study/login-actions/authenticate |
| Session Management Response Identified | Informational | /realms/msc-study/protocol/openid-connect/auth |
| X-Content-Type-Options Header Missing | Low | /cb |

| Operator | Messages seen by ZAP | Alert types | Alert types not raised by the unchanged logins |
|---|---|---|---|
| delete-T1 | 2 | 3 | none |
| delete-T2 | 10 | 14 | none |
| delete-T3 | 10 | 17 | none |
| delete-T4 | 11 | 20 | none |
| delete-T5 | 12 | 21 | none |
| replay-T3 | 14 | 23 | none |
| replay-T4 | 13 | 23 | none |
| insert-error | 13 | 23 | none |
| insert-anomalous | 13 | 23 | none |
| tamper-T3-state | 12 | 23 | none |
| tamper-T2-state | 11 | 20 | none |
| tamper-T1-redirect | 8 | 8 | none |
| tamper-T4-redirect | 12 | 21 | none |
| tamper-T3-code | 12 | 21 | none |
| tamper-T4-code | 12 | 21 | none |
| tamper-T1-response_type | 9 | 5 | none |
| tamper-T5-token_type | 12 | 23 | none |
| tamper-T5-cache | 12 | 23 | none |
| drop-T5-pragma | 12 | 23 | none |
| drop-T1-state | 11 | 20 | none |
| drop-T4-authorization | 12 | 20 | none |
| drop-T5-id_token | 12 | 23 | none |
| move-T4-code-query | 12 | 21 | none |
| swap-T5-id_token | 12 | 23 | none |

Operators with at least one alert not raised by the unchanged logins: 0/24.
