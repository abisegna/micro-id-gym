# fastapi-users

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 15.0.1 | conforming | 5 | CODE_TO_TOKEN | 200 /callback {"access_token":"redacted:c60b44257ef27d32 / 200 /callback {"access_token":"redacted:f440391e661fb003 / 200 /callback {"access_token":"redacted:45e55a3f6bc6bcf2 / 200 /callback {"access_token":"redacted:6e6e02a71903d05e / 200 /callback {"access_token":"redacted:78990eb0a5e5f076 | field:T1.nonce | none |
| 15.0.1 | login-csrf | 5 | CODE_TO_TOKEN | 200 /callback {"access_token":"redacted:58caa535d9e4be3a / 200 /callback {"access_token":"redacted:9e286dcbabf0e3d3 / 200 /callback {"access_token":"redacted:ffec0b2c6076c756 / 200 /callback {"access_token":"redacted:502e66aab4e789c0 / 200 /callback {"access_token":"redacted:fe6b705c98cc0d3e | constraint:C3, constraint:C7, missing:T1, missing:T2 | constraint:C3, constraint:C7, missing:T1, missing:T2 |
| 15.0.2 | conforming | 5 | CODE_TO_TOKEN | 200 /callback {"access_token":"redacted:fa11bf119f92b3bc / 200 /callback {"access_token":"redacted:fb05c176bc6d7ca7 / 200 /callback {"access_token":"redacted:0b8d111770192ddf / 200 /callback {"access_token":"redacted:099e9fac619b4964 | field:T1.nonce | none |
| 15.0.2 | login-csrf | 5 | CODE_TO_TOKEN | 400 /callback {"detail":"OAUTH_INVALID_STATE"} | constraint:C3, constraint:C7, missing:T1, missing:T2, unexpected:Error | constraint:C3, constraint:C7, missing:T1, missing:T2, unexpected:Error |

strict: C7 in affected attack runs 5/5, in fixed attack runs 5/5; flagged conforming runs 10

relaxed: C7 in affected attack runs 5/5, in fixed attack runs 5/5; flagged conforming runs 0
