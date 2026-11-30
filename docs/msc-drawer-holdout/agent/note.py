"""Appends one annotation row: note.py <id> <actions> <expected codes or none>  (client settings from capture.txt)."""
import csv, datetime, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROUND = os.path.join(HERE, '..', os.environ.get('HOLDOUT_ROUND', 'round-2'))
tid, actions, expected = sys.argv[1:4]
settings = ''
for l in open(os.path.join(ROUND, 'traces', tid, 'capture.txt')):
    if l.startswith('client_settings='):
        settings = l.split('=', 1)[1].strip()
rows = list(csv.reader(open(os.path.join(ROUND, 'annotations.csv'))))
if any(r and r[0] == tid for r in rows):
    sys.exit(f'{tid} already annotated')
with open(os.path.join(ROUND, 'annotations.csv'), 'a', newline='') as f:
    csv.writer(f).writerow([tid, settings, actions, expected,
                            datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')])
print('annotated', tid, '->', expected)
