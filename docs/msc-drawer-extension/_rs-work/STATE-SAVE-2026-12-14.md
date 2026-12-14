# Stato salvato a fine sessione (2026-12-14)

## Categorie finali (CATEGORIES-FINAL.md)
DETECT / EXCLUDED (con motivo). Colonna `final_class` in STATUS-REGEN6.csv.

## Numeri (184 advisory)
- DETECT: 100
- EXCLUDED: 36 (6 misurati e non rilevati; 16 da QUEUE.md; 14 OUT da OUT-DECISIONS.md)
- PENDING: 48 (47 NOT-VERIFIABLE da classificare caso per caso; 1 obot)

## Misurati e non rilevati (EXCLUDED, "misurato, non rilevato, limite del test passivo")
- GHSA-m837-g268-mmv7, GHSA-4mxg-3p6v-xgq3 (node-saml, passport-saml): S22/S23/S26 falliscono su entrambe le release. Limite del metodo (il candidato era in senso opposto e contraddiceva SAML Core 2.3.3). Commit 3da254bc, non applicato.
- GHSA-7w99-5wm4-3g79 (better-auth): default 0/5. Modalità `--no-serialize` (commit b0520d83, risultati e52 e4c0cbc1): 4/5 nel batch principale, 19/20 nel supplementare. Sotto 5/5: non DETECT. Un nuovo batch va dichiarato prima.
- GHSA-9r5x-wg6m-x2rc, GHSA-cp3q-vrj2-ghhh (Gitea): token opaco, limite del metodo passivo.
- GHSA-vgj4-345g-jcf8 (Cloudreve): claim `scopes`, limite di mappatura.

## Obot (GHSA-xwmw): PENDING
- Commit 1297686a (obot-run2). Run via flusso reale in modalità senza autenticazione (utente `nobody`).
- Attacco affetto 0.22.1: R6 fallisce 5/5 (HTTP 200). Attacco corretto 0.23.0: R6 passa 5/5 (HTTP 403).
- Mancano le run conformi (agente: non producibili con percorsi locali). Non è ancora DETECT.
- Decisione aperta: (1) trattare il controllo come sostituto e dichiararlo come deviazione, oppure (2) EXCLUDED "non misurabile".

## Fase aperta
- 47 NOT-VERIFIABLE da classificare uno per uno: eseguibile -> run; non eseguibile -> EXCLUDED con categoria 1-5.

## Modifiche al jar e al codice
- Jar condiviso: 378e8b27 (include la patch UAA, commit 4a9af46c).
- Modifiche commesse: R11 presenza iat (b61cdf9d), test iat (15a5750a), flag --no-serialize (b0520d83).
- Modifica non commessa: nessuna nel repo a parte i file già commessi.

## Da ricordare
- ZITADEL wxg7: DETECT con `**` (token coniato in locale). Il paper deve dichiarare il marcatore; l'agente lo classificava senza `**`.
- CXF GHSA-3336: DETECT da live run (S26, commit e8184252 status).
- UAA GHSA-r4v8: DETECT, verdetto approvato dall'autore; evidenza su jar candidato poi applicato (regresso fatto con candidato d602ba17, non con 378e8b27).
- Fediz GHSA-whw7: DETECT `**`. GHSA-qpwj: NOT-VERIFIABLE.
- Container: sms1obot-mcp-server e sms1obot-mcp-server-shim risultano ancora in esecuzione, creati dal run obot via socket. Da rimuovere o confermare. Keycloak 8080 e webapp-* non toccati.
- Pre-existing non committato: statepkce/WRITEUP.txt, StandaloneProxy.java (già committato con b0520d83).

## Prossimi passi
1. Decidere obot (deviazione o EXCLUDED).
2. Classificare i 47 NOT-VERIFIABLE.
3. Decidere se un nuovo batch better-auth va fatto con N e soglia dichiarati.
4. Rimuovere i due container sms1obot-* se sono del run obot.
