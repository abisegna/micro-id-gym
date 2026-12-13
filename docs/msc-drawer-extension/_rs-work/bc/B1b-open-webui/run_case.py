"""B1 (second product), GHSA-rq84-p6rr-vf89 (CVE-2026-70482): open-webui OAuth token-exchange accepts a token issued
to any client. 0.10.2 (affected) / 0.11.0 (fixed). The presented token is in the JSON body (the Logger reads it).
Conforming: a provider token minted for the trusted client 'openwebui'. Attack: a token minted for 'other-app'.
Detection by R10 (azp) + R6. Everything runs on msc-bc-net; the reference jar is HEAD 6ae59d5a (pinned copy).
Usage: python3 run_case.py <scratch dir> <release> <image> <trusted_ids or ''>   (Keycloak + open-webui already up)"""
import json, os, subprocess, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
from common import JAVA, CFG, HERE, sh, check, codes, tabulate
S, REL, IMAGE, TRUSTED = sys.argv[1], sys.argv[2], sys.argv[3], (sys.argv[4] if len(sys.argv) > 4 else '')
CASE = os.path.dirname(os.path.abspath(__file__))
NET, PROXY = 'msc-bc-net', 12324
JAR = S + '/head-pinned.jar'
JARSHA = subprocess.run(['shasum', '-a', '256', JAR], capture_output=True, text=True).stdout.split()[0]
model = json.load(open(os.path.join(CFG, 'reference-token-presentation.json')))
model['presentation'].update({'to': 'Client', 'authorizedParties': ['openwebui']})
for c in model['constraints']:
    if c['id'] == 'R1': c['values'] = ['owui-api']
    if c['id'] == 'R2': c['values'] = ['http://msc-bc-kc3:8080/realms/owui']
json.dump(model, open(os.path.join(CASE, 'model.json'), 'w'), indent=1)
CONFIG = {'listeners': {str(PROXY): 'User-Agent'}, 'endpoints': [{'actor': 'Client', 'host': 'msc-bc-owui:8080', 'path': '*'}],
          'eventLog': 'events.jsonl', 'protocol': 'OIDC', 'sessionId': 'bc-owui', 'webapp': '', 'defaultSource': 'User-Agent',
          'labels': [], 'metadata': ['error'],
          'presentedTokens': {'json': ['token'], 'actors': ['Client'], 'jwks': ['http://msc-bc-kc3:8080/realms/owui/protocol/openid-connect/certs']}}
for sc in ('conforming', 'attack'):
    client = 'openwebui' if sc == 'conforming' else 'other-app'
    for n in range(1, 6):
        run = os.path.join(CASE, 'runs', '%s-%s-%d' % (REL, sc, n)); os.makedirs(run, exist_ok=True)
        json.dump(CONFIG, open(run + '/config.json', 'w'), indent=1)
        sh('docker', 'rm', '-f', 'msc-bc-logger')
        sh('docker', 'run', '-d', '--name', 'msc-bc-logger', '--network', NET, '-v', run + ':/run', '-v', JAR + ':/jar:ro',
           '-w', '/run', 'eclipse-temurin:17-jre', 'java', '-cp', '/jar', 'eu.fbk.msclogger.StandaloneProxy', 'config.json')
        for _ in range(40):
            if 'listener' in sh('docker', 'logs', 'msc-bc-logger').stdout:
                break
            time.sleep(0.5)
        time.sleep(1)
        out = sh('docker', 'run', '--rm', '--network', 'container:msc-bc-logger', '-v', CASE + '/driver.py:/d.py:ro', '-v', S + '/kc3/pw.json:/pw.json:ro',
                 'python:3.12-slim', 'python', '-I', '/d.py', client, '127.0.0.1:%d' % PROXY).stdout.strip()
        time.sleep(1); sh('docker', 'stop', '-t', '3', 'msc-bc-logger'); sh('docker', 'rm', '-f', 'msc-bc-logger')
        open(run + '/driver.log', 'w').write(out + '\n')
        open(run + '/jar.sha256', 'w').write(JARSHA + '\n')
        rep = check(os.path.join(CASE, 'model.json'), run)
        try: dj = json.loads(out)
        except Exception: dj = {}
        print(REL, sc, n, dj.get('azp'), 'http', dj.get('status'), 'session' if dj.get('session') else dj.get('error'), codes(rep), flush=True)
