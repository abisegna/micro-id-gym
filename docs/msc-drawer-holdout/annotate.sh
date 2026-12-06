#!/bin/bash
# Asks, for each trace not yet annotated, what was done and what the checker must report,
# and appends the line to annotations.csv. It does not open the traces and does not run the checker.
cd "$(dirname "$0")/${HOLDOUT_ROUND:-round-2}"
cat <<'EOF'
Possible codes (separate them with ; or write none):
  none                              no deviation
  constraint:C1 ... constraint:C7   violated constraint (Table 8; e.g. C3 = the state received by the Client differs,
                                    C7 = the Client requests the token although the state does not match)
  missing:T2 ... missing:T5         step of the flow never observed (T2 AS response, T3 callback, T4 token request,
                                    T5 token response)
  field:T3.state, field:T3.code     step present but without that field
  unexpected:Error                  error page of the AS or of the Client
  unexpected:duplicate:Callback     callback repeated in the same login
EOF
for d in traces/*/; do
  id=$(basename "$d")
  grep -q "^$id," annotations.csv && continue
  settings=$(sed -n 's/^client_settings=//p' "$d/capture.txt" 2>/dev/null)
  echo
  echo "== Trace $id (Client settings: ${settings:-none})"
  read -r -p "What did you do in the browser? " actions
  read -r -p "Expected codes (e.g. constraint:C3;constraint:C7 or none): " expected
  actions=${actions//,/;}
  echo "$id,$settings,$actions,$expected,$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> annotations.csv
done
echo
echo "Done. Content of annotations.csv:"
cat annotations.csv
