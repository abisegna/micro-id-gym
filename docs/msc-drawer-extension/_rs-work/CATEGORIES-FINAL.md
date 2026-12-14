# Categorie finali del perimetro (decisione dell'autore)

Due classi nel paper: DETECT ed EXCLUDED. Le regole vanno scritte prima di riclassificare i casi e si applicano a tutti.

## DETECT
Requisito violato 5/5 sull'attacco della release affetta, 0/5 sull'attacco della release corretta, run conformi pulite (o con limiti del modello riportati a parte).

## EXCLUDED, con un motivo per ciascun caso
1. **Non misurabile con test passivo:** la precondizione del difetto non compare nei messaggi del flusso (token opachi, stato interno dell'SP, configurazione all'avvio).
2. **Fuori dal perimetro IdM:** difetto di applicazione non legato a un campo del protocollo.
3. **Prodotto commerciale o non eseguibile:** licenza non libera, artefatto non disponibile, release non eseguibili in locale.
4. **Nessuna differenza tra release nel codice:** la correzione non cambia il comportamento osservabile (es. oxia).
5. **Controllo non osservabile sul filo:** la differenza è un rifiuto all'avvio (es. pac4j).

Casi già misurati e non rilevati (run presente, criterio non soddisfatto): vanno in EXCLUDED con la dicitura "misurato, non rilevato, limite del test passivo", con il riferimento alla run. Non vanno mai descritti come "non misurabili".

## Nel paper
Totale del perimetro, numero di DETECT, numero di EXCLUDED con il motivo di ciascuna categoria. Il tasso di rilevamento va riportato sia sul perimetro totale sia sui casi misurati.
