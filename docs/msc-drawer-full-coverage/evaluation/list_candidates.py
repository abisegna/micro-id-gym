"""Listing step of the unseen test set (PROTOCOL.md): reviewed GitHub advisories published 2025-01-01..2026-12-09 in
the listed ecosystems whose summary or details match a field term and a protocol term. Mechanical; no advisory is
read in full here. Usage: python3 list_candidates.py <advisory-database checkout> > ../CANDIDATES.md"""
import glob, json, os, re, sys
ROOT = sys.argv[1]
ECO = {'PyPI', 'npm', 'Go', 'Maven', 'NuGet', 'Packagist', 'RubyGems', 'crates.io'}
FIELD = re.compile(r'\b(state|nonce|csrf|audience|recipient|issuer|redirect_uri)\b', re.I)
PROTO = re.compile(r'\b(oauth|oauth2|openid|oidc|saml)\b', re.I)
DEV = {'CVE-2025-14546', 'CVE-2026-67335', 'CVE-2025-68158', 'CVE-2026-115910', 'CVE-2026-94612'}
rows = []
for f in glob.glob(os.path.join(ROOT, 'advisories', 'github-reviewed', '202[56]', '*', '*', '*.json')):
    a = json.load(open(f))
    pub = a.get('published', '')[:10]
    if not ('2025-01-01' <= pub <= '2026-12-09') or a.get('withdrawn'): continue
    ecos = sorted({x['package']['ecosystem'] for x in a.get('affected', [])} & ECO)
    if not ecos: continue
    text = (a.get('summary') or '') + '\n' + (a.get('details') or '')
    if not (FIELD.search(text) and PROTO.search(text)): continue
    cves = [x for x in a.get('aliases', []) if x.startswith('CVE-')]
    pk = sorted({x['package']['name'] for x in a.get('affected', []) if x['package']['ecosystem'] in ECO})
    rows.append((pub, a['id'], ', '.join(cves) or '-', ', '.join(ecos), ', '.join(pk)[:60], (a.get('summary') or '').replace('|', '/')[:110],
                 'development' if set(cves) & DEV else ''))
rows.sort()
print(f'# Candidates of the unseen test set\n\nListed by `evaluation/list_candidates.py` from github/advisory-database at commit '
      f'`{os.popen("git -C " + ROOT + " rev-parse HEAD").read().strip()}`, before any advisory was read in full. '
      f'{len(rows)} advisories, by publication date.\n')
print('| # | Published | GHSA | CVE | Ecosystem | Packages | Summary | Note |\n|---|---|---|---|---|---|---|---|')
for i, r in enumerate(rows, 1): print(f'| {i} | ' + ' | '.join(r) + ' |')
