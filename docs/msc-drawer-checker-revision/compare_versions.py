"""Applies two builds of MSC Checker to every event log of the repository under every reference model, and lists
the logs whose reported deviations differ.

Usage (from the root of the repository):
    python3 docs/msc-drawer-checker-revision/compare_versions.py OLD.jar [NEW.jar]

OLD.jar: msc-logger-2.jar built at the commit to compare with (git show 68ce535:frontend/msc-logger-2/msc-logger-2.jar > OLD.jar
for the checker frozen before the revision). NEW.jar defaults to frontend/msc-logger-2/msc-logger-2.jar.
The mutated traces (docs/msc-drawer-conformance-keycloak/evaluation/traces) are derived files, not tracked: generate
them first with evaluation/mutate.py. Nothing is written into the repository.
"""
import collections, glob, json, os, subprocess, sys, tempfile

old = sys.argv[1]
new = sys.argv[2] if len(sys.argv) > 2 else 'frontend/msc-logger-2/msc-logger-2.jar'
logs = sorted(p for p in glob.glob('docs/**/*.jsonl', recursive=True) if 'node_modules' not in p)
models = sorted(set(glob.glob('frontend/msc-logger-2/config/reference-*.json')
                    + glob.glob('docs/**/reference-*.json', recursive=True)
                    + glob.glob('docs/msc-drawer-conformance-apps/runs/_models/*.json')))
print(len(logs), 'event logs,', len(models), 'reference models')
tmp = tempfile.mkdtemp()
changed = collections.defaultdict(list)
for m in models:
    out = {}
    for tag, jar in (('old', old), ('new', new)):
        rep = os.path.join(tmp, tag + '.json')
        subprocess.run(['java', '-cp', jar, 'eu.fbk.msclogger.conformance.Checker', m] + logs + ['--json', rep],
                       check=True, stdout=subprocess.DEVNULL)
        out[tag] = {x['run']: sorted({v['code'] for v in x['violations']}) for x in json.load(open(rep))}
    for run in out['old']:
        a, b = set(out['old'][run]), set(out['new'][run])
        if a != b:
            changed[(m, tuple(sorted(b - a)), tuple(sorted(a - b)))].append(run)
for (m, add, rem), runs in sorted(changed.items()):
    print('\nmodel', m, '\n  added  ', list(add), '\n  removed', list(rem), '\n  ', len(runs), 'logs:')
    for r in sorted(runs):
        print('    ', r)
