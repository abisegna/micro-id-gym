"""OSBT's CSRF scenario (osbtlib examples/rp/csrf.py, the file in actions-demo test/csrf.py), adapted to a Client
under test. Same steps and same proxy calls as the original:

  1. the victim logs in at the Client (honest OP, Keycloak) through the OSBT proxy;
  2. the victim's callback URL (code and state of the victim's flow) is taken from the proxy history;
  3. the attacker logs in in a new browser (own account, own Client session), then visits the victim's callback URL.

The original decides with the demo Client's text ("failed to get state"). The Clients here have their own text, so
the decision is: the attack succeeded (OSBT outcome "failed") when the attacker's browser ends up logged in as the
victim; otherwise OSBT outcome "pass". Errors are reported with a non-empty err_msg and are not verdicts.

Environment (set by osbt_run.py): RP, LOGIN, CB, APP, VICTIM, VICTIM_PASS, ATTACKER, ATTACKER_PASS, PROXY, RESULT_FILE.
Writes RESULT_FILE (JSON: outcome, err_msg, the OSBT result sent, the page text and the redacted callback URL).
"""
import json
import os
import re
import sys

sys.path.insert(0, '/opt/osbtlib')

# Chromium from the image (Debian package) instead of the Playwright download; the library calls launch() without it.
import playwright.sync_api._generated as _pw
_orig_launch = _pw.BrowserType.launch


def _launch(self, **kw):
    kw.setdefault('executable_path', os.environ['OSBT_CHROMIUM'])
    return _orig_launch(self, **kw)


_pw.BrowserType.launch = _launch

from osbtlib import BrowserSimulator, Osbtlib  # noqa: E402

RP = os.environ.get('RP', 'http://localhost:9999')
LOGIN = RP + os.environ.get('LOGIN', '/login')
CB = os.environ.get('CB', '/cb')
APP = RP + os.environ.get('APP', '/app')
VICTIM, VICTIM_PASS = os.environ['VICTIM'], os.environ['VICTIM_PASS']
ATTACKER, ATTACKER_PASS = os.environ['ATTACKER'], os.environ['ATTACKER_PASS']
PROXY_SERVER_ENDPOINT = os.environ.get('PROXY', 'http://localhost:8080')
PROXY_EXTENSION_ENDPOINT = os.environ.get('EXT', 'http://localhost:5555')
RESULT_FILE = os.environ['RESULT_FILE']

test_name = "CSRF"
test_description = "- The attacker sends the victim's callback URL (victim's code and state) to the victim's browser"
countermeasure = "- Check that the state of the callback is bound to the browser session that started the flow"

osbt = Osbtlib(proxy_extension_url=PROXY_EXTENSION_ENDPOINT)


def login_script(user, password):
    return f"""
page.locator('input[name="username"]').fill('{user}')
page.locator('input[name="password"]').fill('{password}')
page.locator('button[type="submit"]').click()
print(page.content())
"""


def redact(url):
    return re.sub(r'(code|state)=[^&]+', r'\1=REDACTED', url)


res = {'test': test_name, 'outcome': 'failed', 'err_msg': '', 'attack_succeeded': None, 'victim_marker_seen': None}
bs2 = None
try:
    # the original's call (its host argument carries a scheme and a path, so it matches no flow; kept as it is)
    osbt.proxy.intercept_response(f"{RP}{CB}?code=")

    bs1 = BrowserSimulator(LOGIN, PROXY_SERVER_ENDPOINT)
    bs1.run(login_script(VICTIM, VICTIM_PASS))
    bs1.close()

    # the victim's callback URL: the Location of the OP's redirect to the Client's callback
    traces = osbt.proxy.get_history()
    location = None
    for r in traces['response']:
        for name, value in r['headers'].items():
            if name.lower() == 'location' and f"{CB}?" in value and 'code=' in value:
                location = value
    if location is None:
        raise RuntimeError('no callback URL with a code in the victim flow history')
    res['victim_callback_redacted'] = redact(location)
    osbt.proxy.clean()

    bs2 = BrowserSimulator(LOGIN, PROXY_SERVER_ENDPOINT)
    bs2.run(login_script(ATTACKER, ATTACKER_PASS))
    bs2.visit(location)
    content = bs2.get_content()
    bs2.visit(APP)
    app_content = bs2.get_content()
    bs2.close()
    bs2 = None
    res['page_after_callback'] = content[:4000]
    res['app_page'] = app_content[:2000]

    victim_seen = VICTIM in app_content
    res['victim_marker_seen'] = victim_seen
    res['attack_succeeded'] = victim_seen
    res['outcome'] = 'failed' if victim_seen else 'pass'
    osbt.proxy.clean()
    osbt.cli.send_result(test_name, test_description, res['outcome'], '', countermeasure)
except Exception as e:  # an error is not a verdict
    res['err_msg'] = f'{type(e).__name__}: {e}'
    print('Error:', res['err_msg'])
    try:
        osbt.proxy.clean()
    except Exception:
        pass
    if bs2 is not None:
        try:
            bs2.close()
        except Exception:
            pass
    try:
        osbt.cli.send_result(test_name, test_description, 'failed', res['err_msg'], countermeasure)
    except Exception as e2:
        print('send_result error:', e2)

json.dump(res, open(RESULT_FILE, 'w'), indent=1)
print(json.dumps({k: res[k] for k in ('outcome', 'err_msg', 'attack_succeeded')}))
