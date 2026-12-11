"""Drives one OAuch test run (single-user OAuch, run natively, see ../IDP-RESULTS.md) against a deployment.

OAuch is used as designed: its Running page (/Dashboard/Running/<site>) opens a pop-up and, through its SignalR hub,
sends the pop-up to each authorization URL; the pop-up comes back to OAuch's callback page, which posts the result to
the Running page. The person in front of the browser is replaced by Playwright (Chromium, headless):
- before the run the browser signs in to the IdP once (prelogin), as a tester would before starting OAuch;
- while the run goes on, a per-IdP handler may act in the pop-up (e.g. a consent button) and, as OAuch's page asks the
  person to do, the 'Stalled test' button is clicked when the pop-up has stayed on a page of the IdP (not OAuch's
  callback) for STALL seconds and the button is enabled.
Requests to hosts other than loopback / *.localhost are blocked (the callback page links a web font).
The site configuration is written into OAuch's SQLite database (Sites table), which is what OAuch's own AddSite and
Settings pages do; the results are read from OAuch's export (/Dashboard/ExportData/<site>)."""
import json, os, sqlite3, time, uuid, urllib.parse
from playwright.sync_api import sync_playwright

OAUCH = os.environ.get('OAUCH', 'https://localhost:5190')
DB = os.environ.get('OAUCH_DB', '/private/tmp/claude-501/s/326614501222/scratchpad/oauch-run/oauch.db')
CALLBACK = OAUCH + '/Callback'
STALL = float(os.environ.get('OAUCH_STALL', '8'))
DOCS_OAUTH = ['RFC6749', 'RFC6750', 'RFC6819', 'RFC7636', 'SecBCP', 'RFC9700', 'RFC7009', 'RFC9126', 'RFC9101']
OUTCOMES = {0: 'SpecificationFullyImplemented', 1: 'SpecificationNotImplemented', 2: 'SpecificationPartiallyImplemented',
            3: 'Skipped', 4: 'Failed'}


def create_site(name, s):
    """s: dict with the SiteSettings fields to set (OAuch's names)."""
    settings = {'SelectedStandards': DOCS_OAUTH + (['OIDC'] if s.get('OpenIdIssuer') else []),
                'CallbackUri': CALLBACK, 'DefaultClient': {}, 'AlternativeClient': {}, 'PKCEDefault': 0,
                'ResponseMode': 0, 'ClientAuthenticationMechanism': 0, 'TokenDelay': 0, 'TestMethod': 0}
    settings.update(s)
    sid = str(uuid.uuid4())
    con = sqlite3.connect(DB)
    con.execute('INSERT INTO Sites (SiteId, OwnerId, Name, CurrentConfigurationJson, LatestResultId) VALUES (?,?,?,?,NULL)',
                (sid.upper(), '00000000-0000-0000-0000-000000000000', name[:20], json.dumps(settings, indent=1)))
    con.commit(); con.close()
    return sid


def local(url):
    h = urllib.parse.urlsplit(url).hostname or ''
    return h in ('localhost', '127.0.0.1') or h.endswith('.localhost') or url.startswith(('data:', 'about:', 'blob:'))


def run(site_id, outdir, prelogin=None, popup_handler=None, timeout=2400, extra_headers=None, callback=CALLBACK):
    os.makedirs(outdir, exist_ok=True)
    events = []
    t0 = time.time()
    def ev(*a):
        events.append([round(time.time() - t0, 1)] + list(a))
    with sync_playwright() as p:
        b = p.chromium.launch(headless=True)
        ctx = b.new_context(ignore_https_errors=True)
        ctx.route('**/*', lambda route: route.continue_() if local(route.request.url) else route.abort())
        if extra_headers:            # e.g. a bearer token that the IdP's browser session carries (Backstage)
            for pattern, hdrs in extra_headers.items():
                ctx.route(pattern, lambda route, request=None, h=hdrs: route.continue_(headers={**route.request.headers, **h}))
        if prelogin:
            ev('prelogin', prelogin(ctx))
        page = ctx.new_page()
        popups = []
        page.on('popup', lambda pp: (popups.append(pp), ev('popup')))
        page.goto(f'{OAUCH}/Home', wait_until='load')            # single-user OAuch signs the browser in here
        page.goto(f'{OAUCH}/Dashboard/Running/{site_id}', wait_until='load')
        ev('running-page', page.url)
        last_url, last_change, stalls = None, time.time(), 0
        finished = False
        while time.time() - t0 < timeout:
            try:
                if '/Dashboard/Results/' in page.url:
                    finished = True; break
            except Exception:
                pass
            pp = popups[-1] if popups else None
            url = None
            if pp is not None and not pp.is_closed():
                try: url = pp.url
                except Exception: url = None
            if url != last_url:
                ev('popup-url', (url or '')[:300]); last_url, last_change = url, time.time()
            if pp is not None and not pp.is_closed() and popup_handler:
                try:
                    r = popup_handler(pp)
                    if r: ev('handler', r); last_change = time.time()
                except Exception as e:
                    ev('handler-error', str(e)[:200])
            on_callback = url is not None and url.startswith(callback) and urllib.parse.urlsplit(url).path.rstrip('/') in ('/Callback', '/Callback/Wrong', '/Callback/Caught')
            if url and not on_callback and time.time() - last_change > STALL:
                try:
                    btn = page.locator('#stalledButton')
                    if btn.is_enabled():
                        btn.click(); stalls += 1; ev('stalled-clicked', url[:300]); last_change = time.time()
                except Exception as e:
                    ev('stall-error', str(e)[:200])
            page.wait_for_timeout(500)
        try: log_text = page.inner_text('#log', timeout=1000)
        except Exception: log_text = ''
        resp = ctx.request.get(f'{OAUCH}/Dashboard/ExportData/{site_id}')
        export = resp.json() if resp.ok else None
        b.close()
    json.dump(export, open(os.path.join(outdir, 'oauch-export.json'), 'w'), indent=1)
    json.dump({'finished': finished, 'seconds': round(time.time() - t0), 'stalls': stalls, 'events': events, 'last_log': log_text},
              open(os.path.join(outdir, 'driver.json'), 'w'), indent=1)
    res = outcomes(export)
    json.dump(res, open(os.path.join(outdir, 'outcomes.json'), 'w'), indent=1, sort_keys=True)
    return finished, res


def outcomes(export):
    """{test id: outcome} of the most recent test run in an OAuch export."""
    if not export: return {}
    site = export[0]
    runs = site.get('TestRuns') or []
    if not runs: return {}
    tr = max(runs, key=lambda r: r.get('StartedAt', ''))
    out = {}
    for t in tr.get('TestResults', []):
        o = t.get('Outcome')
        out[t.get('TestId')] = OUTCOMES.get(o, o)
    return out
