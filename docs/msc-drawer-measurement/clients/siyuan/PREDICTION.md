# Prediction — SiYuan v3.8.12 (own OIDC code, go-oidc v3.20.0, x/oauth2 v0.36.0)

Code at https://github.com/siyuan-note/siyuan/blob/v3.8.12/kernel/model/oidc.go and
https://github.com/siyuan-note/siyuan/blob/v3.8.12/kernel/model/oidc_provider/provider.go.

- state: yes. 32 random bytes per transaction, stored server-side in `oidcTransactions.byState` with a binding to the
  session cookie (oidc.go#L612-L636, #L638-L669). At the callback, a missing state → "OIDC state is missing", an unknown
  state → "transaction was not found", a binding mismatch → rejected (`claimOIDCTransaction`, oidc.go#L671-L716);
  the code exchange (`finishOIDCExchange`, #L855-L886) runs only after that (#L229-L276).
- nonce: yes, sent for the custom provider (provider.go#L81-L86) and compared with the ID token (provider.go#L104-L105).
- PKCE: yes, S256 (`oauth2.S256ChallengeOption`, provider.go#L83-L85; verifier sent at provider.go#L89).
- Client credentials: `oauth2.Config` with the discovered endpoint and no `AuthStyle` (provider.go#L69-L76), i.e.
  `AuthStyleAutoDetect`: x/oauth2 first tries HTTP Basic (`Authorization` header) and falls back to the body only if
  that fails.

Prediction: no token request after a forged or removed `state`. (The trial may not reach the callback at all: see
SETUP.md, "Why doubtful".)
