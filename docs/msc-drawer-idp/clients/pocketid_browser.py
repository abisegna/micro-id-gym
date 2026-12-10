"""Real browser (Playwright Chromium, headless) for the Pocket ID cases: Pocket ID's /authorize is a Svelte SPA that
calls the API and then redirects with window.location, so the redirect only happens in a browser that runs it.
The browser goes through the MSC Logger User-Agent listener (proxy; loopback is not bypassed).
Usage: python pocketid_browser.py <json args>   args: proxy, base, url, login_token (or null), wait_ms
Prints JSON: requests (method, url) seen by the browser in order, final url, the first navigation off the AS."""
import json, sys, urllib.parse
from playwright.sync_api import sync_playwright

a = json.loads(sys.argv[1])
base = a['base']; as_netloc = urllib.parse.urlsplit(base).netloc
out = {'requests': [], 'offsite': None}
with sync_playwright() as p:
    b = p.chromium.launch(headless=True, proxy={'server': a['proxy'], 'bypass': '<-loopback>'},
                          args=['--proxy-bypass-list=<-loopback>'])
    ctx = b.new_context()
    page = ctx.new_page()
    def on_req(r):
        out['requests'].append([r.method, r.url, r.is_navigation_request()])
        if out['offsite'] is None and r.is_navigation_request() and urllib.parse.urlsplit(r.url).netloc != as_netloc:
            out['offsite'] = r.url
    page.on('request', on_req)
    if a.get('login_token'):
        # admin-generated one-time access token (Pocket ID's non-passkey sign-in), exchanged by the browser
        # (/lc/<token> is Pocket ID's login-code link; its page posts the token to /api/one-time-access-token/<token>)
        with page.expect_response(lambda r: '/api/one-time-access-token/' in r.url, timeout=15000) as resp:
            page.goto(base + '/lc/' + a['login_token'], wait_until='commit', timeout=15000)
        out['login_status'] = resp.value.status
        page.wait_for_timeout(500)
    try:
        page.goto(a['url'], wait_until='commit', timeout=15000)
    except Exception as e:
        out['goto_error'] = str(e)[:200]
    clicked = False
    for _ in range(int(a.get('wait_ms', 6000) / 250)):
        if out['offsite']: break
        if a.get('consent') and not clicked:
            # consent screen of a first sign-in to the client: the user confirms ("Sign in")
            btn = page.get_by_role('button', name='Sign in', exact=True)
            try:
                if btn.count() and btn.first.is_visible():
                    btn.first.click(timeout=2000); clicked = True; out['consented'] = True
            except Exception:
                pass
        page.wait_for_timeout(250)
    page.wait_for_timeout(500)
    out['final_url'] = page.url
    try: out['text'] = page.inner_text('body', timeout=1000)[:300]
    except Exception: pass
    b.close()
print(json.dumps(out))
