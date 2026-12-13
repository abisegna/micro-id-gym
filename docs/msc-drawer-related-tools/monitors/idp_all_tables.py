"""Tables of idp_monitor_all.py runs (RESULTS-idp-all.md): per case, release and scenario, the monitor's action and the
outcome, from runs/<tool>/<case>-<release>-<scenario>-<k>/run.json. Usage: python3 idp_all_tables.py"""
import glob, json, os, collections
HERE = os.path.dirname(os.path.abspath(__file__))


def load(tool):
    out = collections.OrderedDict()
    for p in sorted(glob.glob(os.path.join(HERE, 'runs', tool, '*', 'run.json'))):
        j = json.load(open(p))
        out.setdefault((j['case'], j['release'], j['scenario']), []).append(j)
    return out


def action(js):
    blocked = sum(1 for j in js if j['monitor_blocked'])
    if not js: return 'not run'
    if blocked == 0: return f'allowed ({len(js)}/{len(js)})'
    return f'BLOCKED in {blocked}/{len(js)}'


def main():
    mon = load('bulwark-idp-all'); none = load('none-idp-all')
    rows = []
    for key in sorted(set(mon) | set(none), key=lambda k: (k[0], k[2], k[1])):
        case, rel, sc = key
        m = mon.get(key, []); n = none.get(key, [])
        outs = sorted({j['outcome'] for j in m}) if m else []
        nouts = sorted({j['outcome'] for j in n}) if n else []
        rows.append(f"| {case} | {sc} | {rel} | {action(m)} | {'; '.join(outs)[:300] or '-'} | {'; '.join(nouts)[:300] or '-'} | {len(m)}+{len(n)} |")
    print('| case | scenario | release | monitor action (runs) | outcome with monitor | outcome without monitor | runs (monitor+none) |')
    print('|---|---|---|---|---|---|---|')
    print('\n'.join(rows))


if __name__ == '__main__':
    main()
