"""Screenshot of MSC Drawer on a recorded run: the MSC drawn by the web app's own renderer (frontend/msc-drawer/script,
poll.js + sequence-diagram.js, fed with the events of the run in the format of MSC Logger's web-app sink) next to the
MSC Checker report of the same run. Usage (from this folder):
  python3 make_screenshot.py <run dir> <checker report json> <title> <out name>
  e.g. python3 make_screenshot.py ../../msc-drawer-idp/runs/authorizer-54072-2.0.1-attack-1 \
       ../../msc-drawer-idp/runs/_report-authorizer-54072.json "Authorizer 2.0.1 - CVE-2026-54072, attack run 1" authorizer-54072-attack
Then: Chrome --headless=new --force-device-scale-factor=2 --window-size=1400,360 --screenshot=<out>.png file://$PWD/<out>.html"""
import html, json, os, shutil, sys
HERE = os.path.dirname(os.path.abspath(__file__)); FE = os.path.join(HERE, '..', '..', '..', 'frontend', 'msc-drawer')
run, report, title, out = sys.argv[1:5]
for d in ('script', 'css'):
    if not os.path.exists(os.path.join(HERE, d)): shutil.copytree(os.path.join(FE, d), os.path.join(HERE, d))
p = os.path.join(HERE, 'script', 'poll.js'); s = open(p).read()   # draw once instead of polling the web app's database
if 'poll_once' not in s: open(p, 'w').write(s.replace('setTimeout(function(){', 'if(typeof poll_once!=="undefined") return; setTimeout(function(){', 1))
data = []
for i, l in enumerate(open(os.path.join(run, 'events.jsonl'))):
    e = json.loads(l)
    lab = f"{i+1}. {e['label']}" + (f" [anomalous: {'; '.join(e['anomalies'])}]" if e['anomalous'] else '')
    data.append({'from': e['src'], 'to': e['dst'], 'label': lab,
                 'params': [{'type': 'q', 'name': k} for k in e['metadata'] if not k.startswith('id_token.')]})
name = os.path.basename(os.path.normpath(run))
rep = [x for x in json.load(open(report)) if os.path.basename(os.path.dirname(x['run'])) == name][0]
rows = ''.join(f"<tr class='{c['status']}'><td>{c['id']}</td><td>{c['status'].upper()}</td><td>{html.escape(c['detail'])}</td></tr>" for c in rep['constraints'])
viol = ', '.join(v['code'] for v in rep['violations']) or 'none'
page = f"""<!DOCTYPE html><html><head><meta charset=utf-8><title>MSC Drawer - {html.escape(title)}</title>
<link href="css/sequence-diagram.css" rel="stylesheet"/><link href="css/style.css" rel="stylesheet"/>
<script src="script/webfontloader.js"></script><script src="script/snap.svg.js"></script><script src="script/underscore.js"></script><script src="script/sequence-diagram.js"></script>
<script>var DATA={json.dumps(data)};var $={{ajax:function(o){{if(o.type=='get'){{o.success(DATA)}}}}}};var poll_once=true;</script>
<script src="script/poll.js"></script>
<style>body{{font-family:Helvetica,Arial;margin:16px}} h3{{margin:4px 0}} .wrap{{display:flex;gap:24px;align-items:flex-start}} table{{border-collapse:collapse;font-size:13px;max-width:520px}} td{{border:1px solid #bbb;padding:4px 6px;vertical-align:top}} tr.fail td{{background:#fde2e2}} tr.pass td{{background:#e3f6e3}} .note{{font-size:12px;color:#555}}</style></head>
<body onload="poll()"><input type=hidden id=sessionId value=x><h3>{html.escape(title)}</h3>
<div class=wrap><div><div class=note>MSC Drawer: message sequence chart drawn from the MSC Logger capture</div><div id="diagram"></div></div>
<div><div class=note>MSC Checker report on the same capture</div><p><b>conforms: {str(rep['conforms']).lower()}</b> &mdash; violations: {viol}</p>
<table>{rows}</table></div></div></body></html>"""
open(os.path.join(HERE, out + '.html'), 'w').write(page)
