Conforming logins: 200; flagged with the relaxed profile: 17; Clients: 5

| Client | Runs flagged | Codes | First message |
|---|---|---|---|
| microsoft-aspnetcore-authentication-open | 5 | malformed:T3, missing:T2 | event 15 (Callback, User-Agent -> Client) matches T3 but failed relevance filtering: [unexpected method POST (expected [GET])] |
| openid-connect-client | 5 | unexpected:Error | event 18 (Error, Client -> User-Agent) is not in the reference model |
| sparkyfitness | 1 | missing:T1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | event 2 (Error, Client -> User-Agent) is not in the reference model |
| yiisoft-yii2-authclient | 5 | unexpected:Error | event 14 (Error, Client -> User-Agent) is not in the reference model |
| zerobyte | 1 | missing:T1, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | event 2 (Error, Client -> User-Agent) is not in the reference model |
