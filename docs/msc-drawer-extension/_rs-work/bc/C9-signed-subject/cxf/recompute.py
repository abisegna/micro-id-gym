"""C9 recomputation of the runA78/cxf-5253 captures (no new run). The stored events hold the fields the Logger of
that time derived from the SAMLResponse, not the message. The message of every run is rebuilt from the genuine
Response that the runA78 driver saved in its scratchpad (attack = the same prepend-sv transform, copied from that
driver), the Logger of C9 derives its fields from it (FieldsTool = Saml.fields), and only the fields of the ACS event
that differ are replaced; the Checker of the same jar is then run on the result. Every replaced field is listed in
recomputed/<run>/field-diff.json. Fidelity check: every other recomputed field must equal the stored one.
Usage: recompute.py <jar> <dir with compiled FieldsTool> <scratch dir with <run>-genuine.xml> <tmp dir>"""
import base64, json, os, re, subprocess, sys, collections
from xml.dom import minidom
H = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(H, '..', '..', '..', 'runA78', 'cxf-5253')
JAR, TOOL, GEN, TMP = sys.argv[1:5]
A, DS = 'urn:oasis:names:tc:SAML:2.0:assertion', 'http://www.w3.org/2000/09/xmldsig#'
VICTIM = json.load(open(os.path.join(SRC, 'case.json')))['victim']

def _gen(resp):   # the genuine signed Assertion: the direct child that holds a Signature
    for n in resp.childNodes:
        if n.nodeType == 1 and n.namespaceURI == A and n.localName == 'Assertion': return n

def prepend_sv(xml, victim):   # verbatim logic of the runA78 saml_driver.py transform
    d = minidom.parseString(xml); resp = d.documentElement
    g = _gen(resp)
    f = g.cloneNode(True)
    for sig in [n for n in f.childNodes if n.nodeType == 1 and n.namespaceURI == DS and n.localName == 'Signature']:
        f.removeChild(sig)
    for nid in f.getElementsByTagNameNS(A, 'NameID'): nid.firstChild.data = victim
    for av in f.getElementsByTagNameNS(A, 'AttributeValue'):
        if av.firstChild: av.firstChild.data = victim
    for sc in f.getElementsByTagNameNS(A, 'SubjectConfirmation'):
        sc.setAttribute('Method', 'urn:oasis:names:tc:SAML:2.0:cm:sender-vouches')
    f.setAttribute('ID', '_sv_' + re.sub(r'\W', '_', victim))
    resp.insertBefore(f, g)
    return d.toxml()

os.makedirs(TMP, exist_ok=True)
tab = collections.OrderedDict()
for rel in ('affected', 'fixed'):
    for scen in ('conforming', 'attack'):
        c = collections.Counter(); served = collections.Counter(); signed = collections.Counter(); mism = 0
        for n in range(1, 6):
            run = '%s-%s-%d' % (rel, scen, n)
            xml = open(os.path.join(GEN, run + '-genuine.xml')).read()
            msg = prepend_sv(xml, VICTIM) if scen == 'attack' else xml
            open(os.path.join(TMP, 'm.b64'), 'w').write(base64.b64encode(msg.encode()).decode())
            out = subprocess.run(['java', '-cp', JAR + ':' + TOOL, 'eu.fbk.msclogger.FieldsTool', os.path.join(TMP, 'm.b64')],
                                 capture_output=True, text=True, check=True).stdout
            new = dict(l.split('\t', 1) for l in out.splitlines() if '\t' in l)
            od = os.path.join(H, 'recomputed', run); os.makedirs(od, exist_ok=True)
            diff = {}; lines = []
            for l in open(os.path.join(SRC, 'runs', run, 'events.jsonl')):
                e = json.loads(l)
                if e.get('label') == 'ACS':
                    m = e['metadata']; loc = m['SAMLMessage']['location']
                    for k, v in new.items():
                        if k in m and m[k]['value'] != v: diff[k] = [m[k]['value'], v]; m[k]['value'] = v
                        elif k not in m and (k.startswith(('AssertionSignature', 'ResponseSignature')) or k == 'SignedSubjectNameID'):
                            diff[k] = [None, v]; m[k] = {'value': v, 'location': loc}
                    for k in list(m):
                        if m[k].get('location') == loc and k not in new and k not in ('AssertionTime',): diff[k] = [m[k]['value'], None]
                if 'username' in e.get('metadata', {}) and e.get('label') != 'Request': served[e['metadata']['username']['value']] += 1
                lines.append(json.dumps(e))
            if 'SignedSubjectNameID' in new: signed[new['SignedSubjectNameID']] += 1
            allowed = {'SignedSubjectNameID', 'AssertionSignatureStatus', 'AssertionSignatureCovers', 'AssertionSignatureSigner'}
            if set(diff) - allowed: mism += 1
            open(os.path.join(od, 'events.jsonl'), 'w').write('\n'.join(lines) + '\n')
            json.dump(diff, open(os.path.join(od, 'field-diff.json'), 'w'), indent=1, sort_keys=True)
            open(os.path.join(od, 'jar.sha256'), 'w').write(subprocess.run(['shasum', '-a', '256', JAR], capture_output=True, text=True).stdout.split()[0] + '\n')
            subprocess.run(['java', '-cp', os.path.abspath(JAR), 'eu.fbk.msclogger.conformance.Checker',
                            '../../../../../runA78/cxf-5253/models/reference-saml-sso.deploy.json', 'events.jsonl', '--json', 'checker-report.json'],
                           capture_output=True, cwd=od)   # relative paths: no absolute path in the report
            rep = json.load(open(os.path.join(od, 'checker-report.json')))[0]
            for x in rep['constraints']:
                if x['status'] == 'fail': c[x['id']] += 1
        print(rel, scen, 'fail', dict(c), '| served', dict(served), '| signed', dict(signed), '| runs with a field changed outside the C9 fields:', mism)
