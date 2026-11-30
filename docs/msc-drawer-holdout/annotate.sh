#!/bin/bash
# Chiede, per ogni traccia non ancora annotata, cosa e' stato fatto e cosa il checker deve segnalare,
# e aggiunge la riga in annotations.csv. Non apre le tracce e non esegue il checker.
cd "$(dirname "$0")/${HOLDOUT_ROUND:-round-2}"
cat <<'EOF'
Codici possibili (separali con ; oppure scrivi none):
  none                              nessuna deviazione
  constraint:C1 ... constraint:C7   vincolo violato (Tabella 8; es. C3 = lo state ricevuto dal Client e' diverso,
                                    C7 = il Client chiede il token anche se lo state non torna)
  missing:T2 ... missing:T5         passo del flusso mai osservato (T2 risposta AS, T3 callback, T4 richiesta token,
                                    T5 risposta token)
  field:T3.state, field:T3.code     passo presente ma senza quel campo
  unexpected:Error                  pagina di errore dell'AS o del Client
  unexpected:duplicate:Callback     callback ripetuta nello stesso login
EOF
for d in traces/*/; do
  id=$(basename "$d")
  grep -q "^$id," annotations.csv && continue
  settings=$(sed -n 's/^client_settings=//p' "$d/capture.txt" 2>/dev/null)
  echo
  echo "== Traccia $id (impostazioni Client: ${settings:-nessuna})"
  read -r -p "Cosa hai fatto nel browser? " actions
  read -r -p "Codici attesi (es. constraint:C3;constraint:C7 oppure none): " expected
  actions=${actions//,/;}
  echo "$id,$settings,$actions,$expected,$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> annotations.csv
done
echo
echo "Fatto. Contenuto di annotations.csv:"
cat annotations.csv
