"""Runs a model that has no previous version over the stored captures and adds the row counts to a regression file.
Usage: python3 newmodel_on_corpus.py <model file name in config/> <scratch dir> <regress json to extend>"""
import json, os, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import JAVA, JAR, CFG, HERE
EXT = os.path.abspath(os.path.join(HERE, '..', '..'))
name, scratch, reg = sys.argv[1:4]
fs = []
for d, _, ff in os.walk(EXT):
    if os.path.join('_rs-work', 'bc') in d:
        continue
    for f in ff:
        if f.endswith('.jsonl'):
            p = os.path.join(d, f)
            if '"label"' in open(p, errors='replace').read():
                fs.append(p)
st, fails = {}, []
out = os.path.join(scratch, 'newmodel.json')
for i in range(0, len(fs), 150):
    subprocess.run([JAVA, '-cp', JAR, 'eu.fbk.msclogger.conformance.Checker', os.path.join(CFG, name)] + fs[i:i + 150] + ['--json', out],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for x in json.load(open(out)):
        for c in x['constraints']:
            k = c['id'] + ' ' + c['status']
            st[k] = st.get(k, 0) + 1
            if c['status'] == 'fail':
                fails.append([os.path.relpath(x['run'], EXT), c['id']])
print(len(fs), st, fails[:10])
d = json.load(open(reg))
d['new_model_on_corpus'] = {'model': name, 'captures': len(fs), 'rows': st, 'fail': fails}
json.dump(d, open(reg, 'w'), indent=1)
