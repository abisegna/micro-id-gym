"""Runs OSBT scenarios against one Client release in the OSBT lab (osbt-lab:v0.0.2, see build.sh and Dockerfile.lab).

One lab container holds the whole test network (OSBT's fixed ports 8080, 5555, 54454, 9999 are inside it; no host port
is published): the OSBT server, mitmproxy with OSBT's proxy extension, the Client under test on localhost:9999, and the
honest OP, a Keycloak 26.4.0 container that shares the lab's network namespace (localhost:9998, its own realm).

Usage: python3 osbt_lab.py CASE RELEASE [--reps 5]
Writes runs/<CASE>/<RELEASE>/rep<k>/run.json and runs/<CASE>/<RELEASE>/summary.json (under this directory).
Each container and the realm are removed at the end of the release.
"""
import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import datetime
import shlex

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..', '..'))          # the micro-id-gym checkout
KNOWN = os.path.join(REPO, 'docs', 'msc-drawer-known-cves')
SHOW = os.path.join(REPO, 'docs', 'msc-drawer-related-tools', 'known-cves-show')
SCRATCH = '/private/tmp/claude-501/s/326614501222/scratchpad/osbt'
WORK = os.path.join(SCRATCH, 'work')            # per release working files (secrets, logs); not in the repo
VENVS = os.path.join(SCRATCH, 'venvs')          # Python environments of the Clients (rebuilt when missing)
EXT = os.path.join(SCRATCH, 'osbt-src', 'proxy', 'extension.py')
LAB_IMAGE = 'osbt-lab:v0.0.2'
KC_IMAGE = 'quay.io/keycloak/keycloak:26.4.0'
REALM = 'msc-rs-osbt'
RP = 'http://localhost:9999'
KC = 'http://localhost:9998'
REDIRECT_PORT = 9999
SECRET_PATTERNS = []   # filled with the run's secrets; replaced by REDACTED in every stored file

# Clients: release -> pip requirements; launch command (run from cwd, inside the lab)
CASES = {
    'fastapi-sso': dict(
        releases={'0.18.0': ['fastapi-sso==0.18.0', 'fastapi', 'uvicorn'], '0.19.0': ['fastapi-sso==0.19.0', 'fastapi', 'uvicorn']},
        cwd='/srv/known-cves-show', start=['uvicorn', 'fastapi_sso_show:app', '--host', '127.0.0.1', '--port', str(REDIRECT_PORT)],
        cb='/cb', login='/login', app='/app', venv='fsso-{rel}'),
    'authlib-csrf': dict(
        releases={'1.6.5': ['authlib==1.6.5', 'flask', 'requests'], '1.6.6': ['authlib==1.6.6', 'flask', 'requests']},
        cwd='/srv/known-cves-show', start=['python', '-c', f'import authlib_show as a; a.app.run(host="127.0.0.1", port={REDIRECT_PORT}, threaded=True)'],
        cb='/cb', login='/login', app='/app', venv='authlib-{rel}'),
}


def sh(args, check=False, capture=True, input_text=None):
    return subprocess.run(args, check=check, capture_output=capture, text=True, input=input_text)


def redact(text):
    for s in SECRET_PATTERNS:
        if s:
            text = text.replace(s, 'REDACTED')
    text = re.sub(r'(code|state|session_state|session_code|access_token|id_token)=[^&\s"\'<>]+', r'\1=REDACTED', text)
    return text


def dexec(container, cmd, env=None, detach=False, check=False):
    args = ['docker', 'exec']
    if detach:
        args.append('-d')
    for k, v in (env or {}).items():
        args += ['-e', f'{k}={v}']
    args += [container] + cmd
    return sh(args, check=check)


def free_gib():
    out = sh(['df', '-k', '/System/Volumes/Data']).stdout.split('\n')[1].split()
    return int(out[3]) / (1024 * 1024)


def teardown(names):
    for n in names:
        sh(['docker', 'rm', '-f', '-v', n])


def wait_port(lab, port, tries=120):
    for _ in range(tries):
        r = dexec(lab, ['python3', '-c', f'import socket,sys; s=socket.socket(); s.settimeout(1); sys.exit(0 if s.connect_ex(("127.0.0.1",{port}))==0 else 1)'])
        if r.returncode == 0:
            return True
        time.sleep(1)
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('case', choices=sorted(CASES))
    ap.add_argument('release')
    ap.add_argument('--reps', type=int, default=5)
    ap.add_argument('--tag', default=None)
    a = ap.parse_args()
    case = CASES[a.case]
    if a.release not in case['releases']:
        raise SystemExit(f'unknown release {a.release}')
    if free_gib() < 12:
        raise SystemExit(f'only {free_gib():.1f} GiB free: stop (Disk section of the brief)')
    tag = a.tag or f'{a.case}-{a.release}'.replace('.', '')
    lab, kc = f'osbt-lab-{tag}', f'osbt-kc-{tag}'
    out_dir = os.path.join(HERE, 'runs', a.case, a.release)
    work = os.path.join(WORK, f'{a.case}-{a.release}')
    os.makedirs(work, exist_ok=True)
    os.makedirs(out_dir, exist_ok=True)
    os.makedirs(VENVS, exist_ok=True)
    kc_admin_pw = secrets.token_urlsafe(18)
    client_secret = secrets.token_urlsafe(24)
    SECRET_PATTERNS[:] = [kc_admin_pw, client_secret, 'verysecure']
    users = {'victim': 'test-user@localhost', 'attacker': 'test-user2'}
    user_pw = 'verysecure'    # throw-away accounts of the lab realm (OSBT's own demo values)

    teardown([kc, lab])
    try:
        sh(['docker', 'run', '-d', '--platform', 'linux/arm64', '--name', lab,
            '-v', f'{work}:/work', '-v', f'{VENVS}:/venvs', '-v', f'{HERE}/scripts:/scripts:ro',
            '-v', f'{EXT}:/opt/osbt/proxy-extension.py:ro', '-v', f'{KNOWN}:/msc-drawer-known-cves:ro',
            '-v', f'{SHOW}:/srv/known-cves-show:ro', LAB_IMAGE], check=True)
        sh(['docker', 'run', '-d', '--name', kc, '--network', f'container:{lab}', '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=admin',
            '-e', f'KC_BOOTSTRAP_ADMIN_PASSWORD={kc_admin_pw}', '-e', 'KC_HTTP_PORT=9998', '-e', f'KC_HOSTNAME={KC}',
            '-e', 'KC_HOSTNAME_STRICT=false', '-e', 'KC_HTTP_ENABLED=true', KC_IMAGE, 'start-dev'], check=True)
        # Keycloak realm, client and users (kc_setup.py waits for Keycloak)
        r = dexec(lab, ['python3', '/scripts/kc_setup.py'], env={
            'KC': KC, 'KC_ADMIN': 'admin', 'KC_ADMIN_PASSWORD': kc_admin_pw, 'REALM': REALM,
            'CLIENT_ID': 'msc-rp', 'CLIENT_SECRET': client_secret,
            'REDIRECT_URIS': f'{RP}{case["cb"]}', 'WEB_ORIGIN': RP,
            'USERS': f'{users["victim"]}={user_pw},{users["attacker"]}={user_pw}'})
        open(os.path.join(work, 'kc_setup.out'), 'w').write(redact(r.stdout + r.stderr))
        if r.returncode:
            raise RuntimeError('kc_setup failed')
        # Client environment (its own Python environment, built once and kept in VENVS)
        venv = '/venvs/' + case['venv'].format(rel=a.release)
        r = dexec(lab, ['sh', '-c', f'test -x {venv}/bin/python || (python3 -m venv {venv} && {venv}/bin/pip install -q --no-cache-dir '
                                     + ' '.join(case['releases'][a.release]) + ')'])
        if r.returncode:
            raise RuntimeError('client environment failed: ' + redact(r.stderr[-800:]))
        ver = dexec(lab, [f'{venv}/bin/pip', 'show', case['releases'][a.release][0].split('==')[0]]).stdout
        ver_line = next((l for l in ver.splitlines() if l.startswith('Version:')), 'unknown')
        issuer = f'{KC}/realms/{REALM}'
        env = {'AUTH_URL': f'{issuer}/protocol/openid-connect/auth', 'TOKEN_URL': f'{issuer}/protocol/openid-connect/token',
               'USERINFO_URL': f'{issuer}/protocol/openid-connect/userinfo', 'OIDC_DISCOVERY': f'{issuer}/.well-known/openid-configuration',
               'CLIENT_ID': 'msc-rp', 'CLIENT_SECRET': client_secret, 'REDIRECT_URI': f'{RP}{case["cb"]}',
               'PYTHONDONTWRITEBYTECODE': '1'}
        start = [f'{venv}/bin/{case["start"][0]}'] + case['start'][1:] if case['start'][0] != 'python' else [f'{venv}/bin/python'] + case['start'][1:]
        dexec(lab, ['sh', '-c', f'cd {case["cwd"]} && exec {" ".join(shlex.quote(x) for x in start)} > /work/client.log 2>&1'], env=env, detach=True)
        if not wait_port(lab, REDIRECT_PORT, tries=120):
            raise RuntimeError('client did not listen on 9999')
        client_ver = ver_line

        summary = {'case': a.case, 'release': a.release, 'client_version': client_ver, 'runs': []}
        for k in range(1, a.reps + 1):
            rep_dir = os.path.join(out_dir, f'rep{k}')
            os.makedirs(rep_dir, exist_ok=True)
            # fresh OSBT server (results are kept in memory), fresh proxy
            dexec(lab, ['sh', '-c', 'pkill -f "[o]sbt server" ; pkill -f "[m]itmdump" ; sleep 1'])
            dexec(lab, ['sh', '-c', 'nohup osbt server > /work/osbt-server.log 2>&1 &'])
            dexec(lab, ['sh', '-c', 'nohup mitmdump --ssl-insecure -s /opt/osbt/proxy-extension.py -p 8080 > /work/mitm.log 2>&1 &'])
            if not wait_port(lab, 54454, 30) or not wait_port(lab, 5555, 30) or not wait_port(lab, 8080, 60):
                raise RuntimeError('OSBT components did not start')
            scen_env = {'RP': RP, 'LOGIN': case['login'], 'CB': case['cb'], 'APP': case['app'],
                        'VICTIM': users['victim'], 'VICTIM_PASS': user_pw, 'ATTACKER': users['attacker'], 'ATTACKER_PASS': user_pw,
                        'PROXY': 'http://localhost:8080', 'EXT': 'http://localhost:5555', 'OSBT_CHROMIUM': '/usr/bin/chromium',
                        'RESULT_FILE': f'/work/scenario-{k}.json'}
            t0 = time.time()
            r = dexec(lab, ['/opt/py/bin/python', '/scripts/osbt_csrf.py'], env=scen_env)
            dur = round(time.time() - t0, 1)
            results = dexec(lab, ['curl', '-s', 'http://localhost:54454/results']).stdout
            report = dexec(lab, ['curl', '-s', 'http://localhost:54454/report']).stdout
            try:
                scen = json.load(open(os.path.join(work, f'scenario-{k}.json')))
            except Exception:
                scen = {'err_msg': 'no scenario result file'}
            rec = {
                'tool': {'name': 'OSBT', 'release': 'v0.0.2', 'release_source': 'github.com/oidc-scenario-based-tester/osbt archive v0.0.2',
                         'source_sha256': '9411ba9c64333d4a9a1ea1c75e4c5218f1e0519afa46db7b3cb79e0d8906000a',
                         'binary_built_from': 'osbt-0.0.2 (go 1.21, CGO_ENABLED=0)', 'osbtlib': 'github.com/oidc-scenario-based-tester/osbtlib @ 0cb8fbd4adbeb714ae58bfd3fc613932baf5fc19',
                         'osbtlib_archive_sha256': '2ece12384b849a2455d9737d058bb6ddbbde12a9edfb40a608f7335b33950a79',
                         'scenario': f'osbtlib examples/rp/csrf.py (actions-demo test/csrf.py), adapted: scripts/osbt_csrf.py'},
                'case': a.case, 'release': a.release, 'client_version': client_ver, 'rep': k,
                'started_utc': datetime.datetime.utcfromtimestamp(t0).isoformat() + 'Z', 'duration_s': dur,
                'scenario_exit_code': r.returncode, 'scenario': scen,
                'osbt_results': json.loads(results) if results.strip().startswith('[') else results,
                'osbt_report_md': report,
                'scenario_stdout': redact(r.stdout[-6000:]), 'scenario_stderr': redact(r.stderr[-3000:]),
                'verdict': ('error' if scen.get('err_msg') else ('failing' if scen.get('outcome') == 'failed' else 'passing')),
            }
            text = redact(json.dumps(rec, indent=1, ensure_ascii=False))
            open(os.path.join(rep_dir, 'run.json'), 'w').write(text)
            summary['runs'].append({'rep': k, 'verdict': rec['verdict'], 'outcome': scen.get('outcome'), 'err_msg': redact(scen.get('err_msg', ''))[:300]})
            print(a.case, a.release, 'rep', k, rec['verdict'], scen.get('err_msg', '')[:120], flush=True)
            dexec(lab, ['sh', '-c', 'pkill -f "[o]sbt server" ; pkill -f "[m]itmdump" ; sleep 1'])
        open(os.path.join(out_dir, 'summary.json'), 'w').write(json.dumps(summary, indent=1))
        # the Client's log (redacted), for the write-up
        open(os.path.join(out_dir, 'client.log'), 'w').write(redact(dexec(lab, ['sh', '-c', 'tail -c 5000 /work/client.log']).stdout))
    finally:
        teardown([kc, lab])
        remaining = sh(['docker', 'ps', '-a', '--filter', f'name={tag}', '--format', '{{.Names}}']).stdout.split()
        print('containers left for', tag, ':', remaining, flush=True)


if __name__ == '__main__':
    main()
