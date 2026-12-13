"""Prints, per run directory, the raw verdict of checker-report.json (first element of the JSON list written by the
Checker): the violation codes and the status of the requirements named on the command line.
Usage: summarize.py <runs dir> <prefix> <id> [<id> ...]"""
import glob, json, os, sys
for d in sorted(glob.glob(os.path.join(sys.argv[1], sys.argv[2] + '*'))):
    p = os.path.join(d, 'checker-report.json')
    if not os.path.exists(p):
        print(os.path.basename(d), 'NO REPORT'); continue
    r = json.load(open(p))[0]
    st = {c['id']: c['status'] for c in r.get('constraints', [])}
    codes = sorted({v['code'] for v in r.get('violations', [])})
    print(os.path.basename(d), ' '.join(f'{i}={st.get(i, "-")}' for i in sys.argv[3:]), '|', ' '.join(codes))
