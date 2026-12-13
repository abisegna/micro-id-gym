"""Prints, per run directory, the violation codes and the failed constraints of checker-report.json (raw output of the
shipped Checker, first element of the JSON list). Usage: summarize.py <runs dir>"""
import glob, json, os, sys
for d in sorted(glob.glob(os.path.join(sys.argv[1], '*'))):
    p = os.path.join(d, 'checker-report.json')
    if not os.path.exists(p):
        print(os.path.basename(d), 'NO REPORT'); continue
    r = json.load(open(p))[0]
    codes = sorted({v['code'] for v in r.get('violations', [])})
    print(os.path.basename(d), 'conforms=' + str(r.get('conforms')), ' '.join(codes))
