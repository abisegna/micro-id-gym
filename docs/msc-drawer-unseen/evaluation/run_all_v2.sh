#!/bin/sh
# Profile v2 (FROZEN-v2.json) on all unseen CVEs that run (13 of 14; Mattermost not reproduced), 5 runs per
# release and scenario, into runs-v2/. --reuse keeps the runs already done, so the script can be resumed.
cd "$(dirname "$0")/.."
export MSC_PROFILE=v2
for c in fastapi_users_eval.py authlib_cache_eval.py roadiz_eval.py airflow_eval.py feathers_eval.py nextauth_eval.py \
         vikunja_eval.py authlib_nonce_eval.py gpustack_eval.py lightsaml_eval.py simplesamlphp_eval.py \
         "saml_artifact_eval.py --case ssp" "saml_artifact_eval.py --case lib"; do
    echo "=== $c $(date -u +%H:%M:%S)"
    python3 evaluation/$c --reuse 2>&1 | tail -4
done
echo "=== done $(date -u +%H:%M:%S)"
