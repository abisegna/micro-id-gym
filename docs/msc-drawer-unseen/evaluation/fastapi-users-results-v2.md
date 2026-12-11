# fastapi-users

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 15.0.1 | conforming | 5 | CODE_TO_TOKEN | 200 /callback {"access_token":"redacted:3dae2a9b96f42882 / 200 /callback {"access_token":"redacted:db4922c642ed23d8 / 200 /callback {"access_token":"redacted:b2d1ec6e58e915ee / 200 /callback {"access_token":"redacted:ffec0b2c6076c756 / 200 /callback {"access_token":"redacted:19aa1a0e6dd061d2 | field:T1.nonce | none |
| 15.0.1 | login-csrf | 5 | CODE_TO_TOKEN | 200 /callback {"access_token":"redacted:f707fb020ccf628d / 200 /callback {"access_token":"redacted:05d0f73b5e72394f / 200 /callback {"access_token":"redacted:58caa535d9e4be3a / 200 /callback {"access_token":"redacted:cbb485e5c5353527 / 200 /callback {"access_token":"redacted:b2ce96b711c2ffb1 | constraint:C22, constraint:C23, constraint:C26, constraint:C3, constraint:C7, missing:T1, missing:T2 | constraint:C22, constraint:C23, constraint:C26, constraint:C3, constraint:C7, missing:T1, missing:T2 |
| 15.0.2 | conforming | 5 | CODE_TO_TOKEN | 200 /callback {"access_token":"redacted:b5d063c6083f2e4a / 200 /callback {"access_token":"redacted:df1c6541965b60b3 / 200 /callback {"access_token":"redacted:66471bd56327e80a / 200 /callback {"access_token":"redacted:b8c55e75e7856553 / 200 /callback {"access_token":"redacted:884dea4f0ef79394 | field:T1.nonce | none |
| 15.0.2 | login-csrf | 5 | CODE_TO_TOKEN | 400 /callback {"detail":"OAUTH_INVALID_STATE"} | constraint:C22, constraint:C23, constraint:C3, constraint:C7, missing:T1, missing:T2, unexpected:Error | constraint:C22, constraint:C23, constraint:C3, constraint:C7, missing:T1, missing:T2, unexpected:Error |

strict: C26 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 10

relaxed: C26 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
