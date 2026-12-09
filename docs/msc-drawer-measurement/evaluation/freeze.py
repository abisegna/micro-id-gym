"""Writes ../frozen/FROZEN.json: SHA-256 of every component the measurement must not change (Phase 1.1)."""
import hashlib, json, os, subprocess
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ['frozen/msc-logger-2.jar', 'frozen/reference-oidc-code-confidential.json', 'frozen/reference-oauth-code-confidential.json',
         '../msc-drawer-standard-profile/standard_profile_eval.py', '../msc-drawer-conformance-apps/setup_realm.py',
         '../msc-drawer-conformance-keycloak/config/oidc-keycloak.json', 'evaluation/browser.py', 'evaluation/measure_eval.py']
sha = {f: hashlib.sha256(open(os.path.join(ROOT, f), 'rb').read()).hexdigest() for f in FILES}
kc = subprocess.run(['docker', 'inspect', '-f', '{{.Image}}', 'msc-drawer-conformance-keycloak-keycloak-1'], capture_output=True, text=True).stdout.strip()
json.dump({'jar_source': 'git show e7a9100:frontend/msc-logger-2/msc-logger-2.jar', 'model_source': 'frontend/msc-logger-2/config/reference-oidc-code-confidential.json at fcaa97dd',
           'keycloak_image': kc, 'sha256': sha}, open(os.path.join(ROOT, 'frozen', 'FROZEN.json'), 'w'), indent=1)
print(json.dumps(sha, indent=1), kc)
