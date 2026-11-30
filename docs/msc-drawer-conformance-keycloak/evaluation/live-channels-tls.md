# Live runs over HTTPS: whole trace vs browser-visible part vs recorded outcome

| Scenario | Runs | Outcome | Findings, whole trace | Findings, browser-visible part |
|---|---|---|---|---|
| conforming | 5 | token | none | none |
| state-checked | 5 | rejected | constraint:C3, missing:T4, missing:T5, unexpected:Error | constraint:C3, unexpected:Error |
| csrf | 5 | token | constraint:C3, constraint:C7 | constraint:C3 |
| redirect-strict | 5 | as_error | constraint:C1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | constraint:C1, missing:T2, missing:T3, unexpected:Error |
| redirect-lax | 5 | redirected_to_test_uri | constraint:C1, missing:T3, missing:T4, missing:T5 | constraint:C1, missing:T3 |
| client-secret-post | 5 | token | field:T4.Authorization, malformed:T4 | none |
| http-drop-code | 5 | token_failed | constraint:C4, field:T3.code, malformed:T3, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, unexpected:Error |
| http-drop-state | 5 | rejected | constraint:C3, field:T3.state, missing:T4, missing:T5, unexpected:Error | constraint:C3, field:T3.state, unexpected:Error |
| http-drop-state-unchecked | 5 | token | constraint:C3, constraint:C7, field:T3.state | constraint:C3, field:T3.state |

Findings on the whole trace: 9 distinct finding sets; each identifies a single outcome.

Findings on the browser-visible part: 8 distinct finding sets; each identifies a single outcome.
