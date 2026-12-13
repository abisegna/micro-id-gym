"""Reads the stored SSO-Monitor outputs (SSOMON_DIR/runs/<case>-<release>/attempt-<n>/<analysis>/), writes a redacted
copy under runs/ next to this file, and compares, for each case, the result.json of every analyser on the affected and
on the fixed release (and the HARs the tool recorded). Nothing is judged here beyond 'equal / different after
normalisation'; the normalisation is listed in NORMALISED below and in RESULTS.md.
Usage: compare.py [--copy]    (--copy: also write the redacted copy)"""
import base64, json, os, re, sys, urllib.parse, zlib
HERE = os.path.dirname(os.path.abspath(__file__))
DOCS = os.environ.get('MSC_DOCS') or os.path.abspath(os.path.join(HERE, '..', '..'))
SRC = os.path.join(os.environ['SSOMON_DIR'], 'runs'); DST = os.path.join(os.environ.get('SSOMON_OUT', HERE), 'runs')
ENV = dict(l.strip().split('=', 1) for l in open(os.path.join(DOCS, 'msc-drawer-conformance-keycloak', '.env')) if '=' in l and not l.startswith('#'))
SECRETS = sorted(({v for k, v in ENV.items() if v and ('PASSWORD' in k or 'SECRET' in k)} | {os.environ.get(k, '') for k in ('MSC_TEST_PASSWORD', 'MSC_TEST_SECRET')}) - {''}, key=len, reverse=True)
ANALYSES = ['landscape_analysis', 'login_trace_analysis', 'wildcard_receiver_analysis', 'privacy_analysis']
# one-time values in URLs and bodies (redacted in the copy; replaced by a placeholder that keeps presence and length class for the comparison)
ONE_TIME = ('code', 'state', 'nonce', 'session_state', 'access_token', 'id_token', 'refresh_token', 'token', 'session_code', 'execution', 'client_data', 'tab_id',
            'code_challenge', 'code_verifier', 'client_secret', 'password', 'username', 'csrf_token', 'csrfToken')
PARAM = re.compile(r'(?<![A-Za-z0-9_])(' + '|'.join(ONE_TIME) + r')=([^&#"\'\s\\<>]*)')
JWT = re.compile(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*')
UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')


def red(s):
    """Redaction of a string: secrets of the test environment, one-time protocol values, JWTs."""
    for v in SECRETS: s = s.replace(v, '<redacted>').replace(urllib.parse.quote(v, safe=''), '<redacted>')
    s = PARAM.sub(lambda m: f'{m.group(1)}=<redacted:{len(m.group(2))} chars>', s)
    return JWT.sub('<redacted:JWT>', s)


def red_obj(o, key=None):
    if isinstance(o, dict):
        if 'idp_password' in o: o = dict(o, idp_password='<redacted>')
        if 'name' in o and 'value' in o and isinstance(o['value'], str) and (key in ('cookies',) or str(o['name']).lower() in ('cookie', 'set-cookie', 'authorization') or o['name'] in ONE_TIME):
            o = dict(o, value=f"<redacted:{len(o['value'])} chars>")
        return {k: red_obj(v, k) for k, v in o.items()}
    if isinstance(o, list): return [red_obj(v, key) for v in o]
    return red(o) if isinstance(o, str) else o


def har_redact(har):
    for e in har.get('log', {}).get('entries', []):
        host = urllib.parse.urlsplit(e['request']['url']).netloc
        pd = e['request'].get('postData')
        if pd: e['request']['postData'] = {'mimeType': pd.get('mimeType'), 'text': f"<redacted:{len(pd.get('text') or '')} chars>", 'params': [{'name': p.get('name'), 'value': '<redacted>'} for p in pd.get('params', [])]}
        c = e['response'].get('content', {}); mt = (c.get('mimeType') or '').lower()
        if c.get('text') is not None and (host == 'localhost:8080' or not any(x in mt for x in ('html', 'json', 'text/plain'))):
            c['text'] = f"<omitted:{len(c['text'])} chars>"; c.pop('encoding', None)
    return red_obj(har)


def copy_run(src, dst):
    os.makedirs(dst, exist_ok=True)
    for f in sorted(os.listdir(src)):
        p = os.path.join(src, f)
        if os.path.isdir(p): copy_run(p, os.path.join(dst, f)); continue
        if f.endswith(('.db', '.sqlite3')) or f == 'app.mjs': continue          # the Client's own files
        if f.endswith('.png'): open(os.path.join(dst, f), 'wb').write(open(p, 'rb').read()); continue
        raw = open(p, errors='replace').read()
        if f.endswith('.har'):
            try: out = json.dumps(har_redact(json.loads(raw)), indent=1)
            except Exception as ex: out = f'<not a HAR: {type(ex).__name__}, {len(raw)} bytes>'
        elif f.endswith('.json'):
            try: out = json.dumps(red_obj(json.loads(raw)), indent=1)
            except Exception: out = red(raw)
        else: out = red(raw)
        open(os.path.join(dst, f), 'w').write(out)


# ---- comparison -------------------------------------------------------------------------------------------------------
NORMALISED = ['timings and *_duration_seconds (wall-clock)', 'file names of screenshots/HARs (random UUIDs)', 'values of one-time parameters (' + ', '.join(ONE_TIME[:6]) + ', ...): replaced by <v>',
              'timestamps, cookie expiry times, UUIDs']


def norm(o, key=None):
    if isinstance(o, dict):
        return {k: norm(v, k) for k, v in o.items() if not (k == 'timings' or k.endswith('_duration_seconds') or k in ('expires', 'timestamp'))}
    if isinstance(o, list): return [norm(v, key) for v in o]
    if isinstance(o, str):
        if key == 'filename': return '<file>'
        s = PARAM.sub(lambda m: f'{m.group(1)}=<v>', o); s = JWT.sub('<JWT>', s); return UUID.sub('<uuid>', s)
    return o


def flat(o, pre=''):
    if isinstance(o, dict):
        for k, v in o.items(): yield from flat(v, f'{pre}.{k}' if pre else k)
    elif isinstance(o, list):
        if not o: yield pre, []
        for i, v in enumerate(o): yield from flat(v, f'{pre}[{i}]')
    else: yield pre, o


def diff(a, b):
    fa, fb = dict(flat(norm(a))), dict(flat(norm(b)))
    return [(k, fa.get(k, '<absent>'), fb.get(k, '<absent>')) for k in sorted(set(fa) | set(fb)) if fa.get(k, '<absent>') != fb.get(k, '<absent>')]


def har_view(path):
    """What the HAR shows of each exchange: method, host+path, names of query parameters, status, names of cookies set, names of cookies sent, Location (normalised)."""
    out = []
    for e in json.load(open(path)).get('log', {}).get('entries', []):
        u = urllib.parse.urlsplit(e['request']['url'])
        if u.netloc.startswith('localhost') is False: continue                   # extension and mock traffic
        loc = next((h['value'] for h in e['response'].get('headers', []) if h['name'].lower() == 'location'), None)
        out.append(dict(method=e['request']['method'], url=f'{u.netloc}{u.path}', query=sorted(urllib.parse.parse_qs(u.query, keep_blank_values=True)), status=e['response'].get('status'),
                        set_cookie=sorted({c['name'] for c in e['response'].get('cookies', [])}), cookie=sorted({c['name'] for c in e['request'].get('cookies', [])}) if u.netloc != 'localhost:8080' else '(not compared: cookies of other localhost ports reach Keycloak too)',
                        location=norm(loc) if loc else None))
    return out


def latest(case_rel):
    base = os.path.join(SRC, case_rel); n = sorted(int(x.split('-')[1]) for x in os.listdir(base) if x.startswith('attempt-'))
    return [os.path.join(base, f'attempt-{i}') for i in n]


def load(d, a):
    p = os.path.join(d, a, 'result.json'); return json.load(open(p)) if os.path.exists(p) else None


if __name__ == '__main__':
    if '--copy' in sys.argv:
        for cr in sorted(os.listdir(SRC)): copy_run(os.path.join(SRC, cr), os.path.join(DST, cr))
    pairs = json.load(open(os.path.join(HERE, 'pairs.json')))    # case: [affected dir, fixed dir] (relative to runs/)
    report = {}
    for case, (aff, fix) in pairs.items():
        report[case] = {'affected': aff, 'fixed': fix, 'analyses': {}}
        for a in ANALYSES:
            ra, rb = load(os.path.join(SRC, aff), a), load(os.path.join(SRC, fix), a)
            if ra is None or rb is None: report[case]['analyses'][a] = {'status': 'no result.json', 'affected': ra is not None, 'fixed': rb is not None}; continue
            entry = {'status': 'compared', 'differences': [dict(field=k, affected=x, fixed=y) for k, x, y in diff(ra, rb)], 'fields_compared': len(dict(flat(norm(ra))))}
            hd = []
            for d_, lab in ((aff, 'affected'), (fix, 'fixed')):
                hars = sorted(f for f in os.listdir(os.path.join(SRC, d_, a)) if f.endswith('.har'))
                entry.setdefault('hars', {})[lab] = len(hars)
            ha = [har_view(os.path.join(SRC, aff, a, f)) for f in sorted(os.listdir(os.path.join(SRC, aff, a))) if f.endswith('.har')]
            hb = [har_view(os.path.join(SRC, fix, a, f)) for f in sorted(os.listdir(os.path.join(SRC, fix, a))) if f.endswith('.har')]
            # HAR file names are random: compare as multisets of exchanges
            ea = sorted(json.dumps(x, sort_keys=True) for h in ha for x in h); eb = sorted(json.dumps(x, sort_keys=True) for h in hb for x in h)
            entry['har_exchanges'] = {'affected': len(ea), 'fixed': len(eb)}
            entry['har_only_affected'] = [json.loads(x) for x in ea if x not in eb]; entry['har_only_fixed'] = [json.loads(x) for x in eb if x not in ea]
            # storage state of the browser after the login trace (cookies: name, domain, path, flags; values are one-time)
            def storage(d_):
                out = []
                for f in sorted(os.listdir(os.path.join(SRC, d_, a))):
                    if 'storage-state' in f:
                        st = json.load(open(os.path.join(SRC, d_, a, f)))
                        out += sorted(json.dumps({k: c.get(k) for k in ('name', 'domain', 'path', 'httpOnly', 'secure', 'sameSite')}, sort_keys=True) for c in st.get('cookies', []))
                        out += sorted(json.dumps({'origin': o.get('origin'), 'localStorage': sorted(x['name'] for x in o.get('localStorage', []))}, sort_keys=True) for o in st.get('origins', []))
                return out
            sa, sb = storage(aff), storage(fix)
            entry['storage_only_affected'] = [json.loads(x) for x in sa if x not in sb]; entry['storage_only_fixed'] = [json.loads(x) for x in sb if x not in sa]
            report[case]['analyses'][a] = entry
    json.dump(report, open(os.path.join(os.environ.get('SSOMON_OUT', HERE), 'comparison.json'), 'w'), indent=1)
    for case, r in report.items():
        for a, e in r['analyses'].items():
            print(case, a, e['status'], 'result fields differing:', len(e.get('differences', [])), 'HAR exchanges only-affected/only-fixed:', len(e.get('har_only_affected', [])), len(e.get('har_only_fixed', [])), 'storage only-affected/only-fixed:', len(e.get('storage_only_affected', [])), len(e.get('storage_only_fixed', [])))
