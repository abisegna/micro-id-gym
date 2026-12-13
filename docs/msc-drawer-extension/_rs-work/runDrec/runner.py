"""Runs one gosaml2 case: for each release, 5 conforming and 5 attack runs (in order), each through the MSC Logger
(reference jar) with the Go SP in a container. Run directories are created new (an existing one aborts).
Usage: runner.py <case_dir> <runs_subdir> <cid> <victim> <transform> <release_label=binary_path> ... [--reps N]"""
import json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lib as L

CONTAINER = 'msc-rs-runDrec-sp'


def start_sp(binpath, cid):
    subprocess.run(['docker', 'rm', '-f', CONTAINER], capture_output=True)
    r = subprocess.run(['docker', 'run', '-d', '--name', CONTAINER, '-p', f'127.0.0.1:{L.SP_PORT}:{L.SP_PORT}',
                        '-v', binpath + ':/sp/sp-bin:ro', '-v', os.path.join(L.SCRATCH, 'idp-go.xml') + ':/idp.xml:ro',
                        '-e', f'PORT={L.SP_PORT}', '-e', f'CID={cid}', '-e', 'IDP_METADATA_FILE=/idp.xml',
                        'golang:1.22-alpine', '/sp/sp-bin'], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def stop_sp():
    subprocess.run(['docker', 'rm', '-f', CONTAINER], capture_output=True)


def one_run(case_dir, runs_sub, rel, scen, n, cid, victim, transform, binpath, model):
    name = f'{rel}-{scen}-{n}'
    d = os.path.join(case_dir, runs_sub, name)
    os.makedirs(d)
    events = os.path.join(d, 'events.jsonl')
    cfg = L.logger_config(d, cid)
    proxy = L.start_proxy(d, cfg); time.sleep(1.5)
    log = ''
    try:
        start_sp(binpath, cid)
        assert L.wait_port(L.SP_PORT, '/app'), 'SP did not start'
        time.sleep(1)
        tf = ['--transform', 'none'] if scen == 'conforming' else ['--transform', transform, victim]
        cmd = [L.PY, os.path.join(HERE, 'driver.py'), '--proxy', f'http://127.0.0.1:{L.P_PROXY}',
               '--sp', f'http://localhost:{L.SP_PORT}', '--login', '/login', '--acs', '/acs', '--app', '/app'] + tf
        o = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
        log = o.stdout + o.stderr[-1500:]
        open(os.path.join(d, 'driver.log'), 'w').write(log)
    finally:
        stop_sp()
        proxy.terminate(); proxy.wait(timeout=30)
    time.sleep(1)
    rep = L.checker(model, events, os.path.join(d, 'checker-report.json'))
    rep['run'] = name
    json.dump(rep, open(os.path.join(d, 'checker-report.json'), 'w'), indent=1)
    oc = [l for l in log.splitlines() if l.startswith('outcome:')]
    print(f'  {name}: fails={L.failed(rep)} | {oc[-1][:130] if oc else "NO OUTCOME " + log[-200:]}', flush=True)
    return rep


if __name__ == '__main__':
    args = sys.argv[1:]
    reps = int(args[args.index('--reps') + 1]) if '--reps' in args else L.REPS
    if '--reps' in args:
        del args[args.index('--reps'):args.index('--reps') + 2]
    case_dir, runs_sub, cid, victim, transform = args[:5]
    rels = [x.split('=', 1) for x in args[5:]]
    model = L.build_model(os.path.join(case_dir, 'models', 'reference-saml-sso.deploy.json'),
                          f'http://localhost:{L.SP_PORT}/acs')
    assert not subprocess.run(['lsof', '-ti', f'tcp:{L.P_PROXY}', '-sTCP:LISTEN'], capture_output=True, text=True).stdout.strip()
    print('jar sha256:', L.sha(L.JAR)[:16], flush=True)
    for rel, binpath in rels:
        print(f'== release {rel} ==', flush=True)
        for scen in ('conforming', 'attack'):
            for n in range(1, reps + 1):
                one_run(case_dir, runs_sub, rel, scen, n, cid, victim, transform, binpath, model)
