# Capture fidelity of MSC Logger 2 on the live runs over HTTPS

| Scenario | Runs | Reference messages per run | Captured events per run | Sender and receiver as reference | Protocol role as reference |
|---|---|---|---|---|---|
| conforming | 5 | 10 | 10 | 50/50 | 50/50 |
| state-checked | 5 | 8 | 8 | 40/40 | 40/40 |
| csrf | 5 | 10 | 10 | 50/50 | 50/50 |
| redirect-strict | 5 | 4 | 4 | 20/20 | 20/20 |
| redirect-lax | 5 | 6 | 6 | 30/30 | 30/30 |
| client-secret-post | 5 | 10 | 10 | 50/50 | 50/50 |
| http-drop-code | 5 | 10 | 10 | 50/50 | 45/50 |
| http-drop-state | 5 | 8 | 8 | 40/40 | 40/40 |
| http-drop-state-unchecked | 5 | 10 | 10 | 50/50 | 50/50 |
| **All** | 45 | | | 380/380 | 375/380 |

Disagreements (reference -> captured):

- Callback -> Request: 5
