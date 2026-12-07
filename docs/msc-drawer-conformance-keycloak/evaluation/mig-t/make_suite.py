"""Generates msg_def.json and oidc-profile-suite.json (MIG-L) from the reference model.

Usage: python3 make_suite.py
Reads frontend/msc-logger-2/config/reference-oidc-code-confidential.json; writes msg_def.json and
oidc-profile-suite.json next to this script. Each test is named after the MSC Checker deviation code it encodes
(field:T1.state, value:T1.response_type, location:T4.code, constraint:C3, ...), so that a failed test maps to
exactly one code. See README.md for what is encoded and what is not.
"""
import json, os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
MODEL = os.path.join(ROOT, '..', '..', 'frontend', 'msc-logger-2', 'config', 'reference-oidc-code-confidential.json')
model = json.load(open(MODEL))
T = {t['id']: t for t in model['transitions']}
REQ ={'T1': True, 'T2': False, 'T3': True, 'T4': True, 'T5': False}

# Message types. Each transition is identified by the content of its own HTTP message, with the rule MSC Logger
# uses to label the event (config/oidc-keycloak.json, "labels": path and mandatory/required parameters), so that a
# test can fail on any requirement that is not part of the identification. Differences from the logger rule:
# - T2 and T5 are responses: MIG-T checks a response type on the response only, so they are identified by the
#   parameter the logger requires (code in the Location query; access_token in the JSON body) without the path of
#   the request they answer. This also identifies them when the exchange has no request (reordered traces).
# - T4: the logger's mandatory parameters are grant_type and code, in any location. MIG-L has no disjunction across
#   message sections, so a location-independent "code is present" cannot be part of the identification; T4 is
#   identified by method and path (POST, from the endpoint configuration) and grant_type in the body.
AS_PATH = '/realms/msc-study/protocol/openid-connect'
MSG_TYPES = [
    dict(name='AuthRequest', **{'is request': True}, checks=[
        {'in': 'url', 'check regex': rf'^[A-Z]+ {AS_PATH}/auth[?\s]'},
        {'in': 'url', 'check regex': r'[?&]response_type='},
        {'in': 'url', 'check regex': r'[?&]client_id='},
        {'in': 'url', 'check regex': r'[?&]redirect_uri='}]),
    dict(name='AuthResponse', **{'is request': False}, checks=[
        {'in': 'head', 'check regex': r'(?m)^Location: [^\r\n]*[?&]code='}]),
    dict(name='Callback', **{'is request': True}, checks=[
        {'in': 'url', 'check regex': r'^[A-Z]+ /cb[?\s]'},
        {'in': 'url', 'check regex': r'[?&]code='}]),
    dict(name='TokenRequest', **{'is request': True}, checks=[
        {'in': 'url', 'check regex': rf'^POST {AS_PATH}/token[?\s]'},
        {'in': 'body', 'check regex': r'(?:^|&)grant_type='}]),
    dict(name='TokenResponse', **{'is request': False}, checks=[
        {'in': 'body', 'check regex': r'"access_token"\s*:'}]),
]
LABEL = {'T1': 'AuthRequest', 'T2': 'AuthResponse', 'T3': 'Callback', 'T4': 'TokenRequest', 'T5': 'TokenResponse'}

# Location of a field when the model does not fix one: where RFC 6749 / OIDC Core and the recorded runs put it.
DEFAULT_LOC = {('T1', 'scope'): 'query', ('T1', 'nonce'): 'query',
               ('T3', 'code'): 'query', ('T3', 'state'): 'query',
               ('T4', 'redirect_uri'): 'body',
               ('T5', 'token_type'): 'json body', ('T5', 'id_token'): 'json body',
               ('T5', 'Cache-Control'): 'header', ('T5', 'Pragma'): 'header'}
REQ_LOCS = ['query', 'header', 'body', 'json body']
RESP_LOCS = ['location query', 'header', 'body', 'json body']
SECTION = {'query': 'url', 'header': 'head', 'location query': 'head', 'body': 'body', 'json body': 'body'}


def loc_of(tid, f):
    return T[tid].get('locations', {}).get(f) or DEFAULT_LOC[(tid, f)]


def present(f, loc):
    """Regex matching the field in a location (Java syntax). MIG-T URL-decodes the section before matching."""
    return {'query': rf'[?&]{f}=',
            'header': rf'(?m)^{f}:',
            'location query': rf'(?m)^Location: [^\r\n]*[?&]{f}=',
            'body': rf'(?:^|&){f}=',
            'json body': rf'"{f}"\s*:'}[loc]


def value(f, loc):
    """Regex whose match is the value of the field (lookbehind on the field name)."""
    return {'query': rf'(?<=[?&]{f}=)[^&\s]*',
            'header': rf'(?m)(?<=^{f}:[ \t]{{0,16}})(?=\S)[^\r\n]*',
            'location query': rf'(?m)(?<=^Location: [^\r\n]{{0,8192}}[?&]{f}=)[^&\s]*',
            'body': rf'(?<=(?:^|&){f}=)[^&]*',
            'json body': rf'(?<="{f}"\s{{0,16}}:\s{{0,16}}")[^"]*'}[loc]


def wrong_value(f, loc, v, ci):
    """Regex matching the field only when it is present with a value other than v ("if present, equals v")."""
    vv = rf'(?i:\Q{v}\E)' if ci else rf'\Q{v}\E'
    return {'query': rf'(?<=[?&]{f}=)(?!{vv}(?:&|\s|$))[^&\s]*',
            'header': rf'(?m)(?<=^{f}:[ \t]{{0,16}})(?=\S)(?!{vv}\s*$)[^\r\n]*',
            'location query': rf'(?m)(?<=^Location: [^\r\n]{{0,8192}}[?&]{f}=)(?!{vv}(?:&|\s|$))[^&\s]*',
            'body': rf'(?<=(?:^|&){f}=)(?!{vv}(?:&|$))[^&]*',
            'json body': rf'(?<="{f}"\s{{0,16}}:\s{{0,16}}")(?!{vv}")[^"]*'}[loc]


def test(name, description, operations):
    return {'test': {'name': name, 'description': description, 'type': 'passive', 'sessions': ['main'],
                     'operations': operations}}


def op(tid, checks=None, message_operations=None):
    o = {'message type': LABEL[tid]}
    if message_operations:
        o['message operations'] = message_operations
    if checks:
        o['checks'] = checks
    return o


tests = []
for tid, t in T.items():
    for f in t.get('required', []):
        loc = loc_of(tid, f)
        tests.append(test(f'field:{tid}.{f}', f'{tid} ({t["label"]}) carries {f} (looked for in its {loc})',
                          [op(tid, [{'in': SECTION[loc], 'check regex': present(f, loc), 'is present': True}])]))
    for f, v in t.get('values', {}).items():
        loc = loc_of(tid, f)
        ci = f in model.get('caseInsensitive', [])
        tests.append(test(f'value:{tid}.{f}', f'if present, {tid}.{f} is {v}' + (' (case-insensitive)' if ci else ''),
                          [op(tid, [{'in': SECTION[loc], 'check regex': wrong_value(f, loc, v, ci),
                                     'is present': False}])]))
    for f, loc in t.get('locations', {}).items():
        others = [l for l in (REQ_LOCS if REQ[tid] else RESP_LOCS) if l != loc]
        tests.append(test(f'location:{tid}.{f}', f'{tid}.{f} appears in no location other than {loc} '
                                                 f'(not in: {", ".join(others)})',
                          [op(tid, [{'in': SECTION[l], 'check regex': present(f, l), 'is present': False}
                                    for l in others])]))

for c in model['constraints']:
    if c['type'] == 'oneOf':
        tid, f = c['field'].split('.')
        loc = loc_of(tid, f)
        tests.append(test(f'constraint:{c["id"]}', c['description'],
                          [op(tid, [{'in': SECTION[loc], 'check regex': value(f, loc), 'is in': c['values']}])]))
    elif c['type'] == 'equal':
        tid, f = c['field'].split('.')
        oid, of = c['other'].split('.')
        oloc, floc = loc_of(oid, of), loc_of(tid, f)
        var = f'{oid}_{of}'
        if oloc == 'query':
            save = {'from': 'url', 'save': of, 'as': var}
        else:
            save = {'from': SECTION[oloc], 'save match': value(of, oloc), 'as': var}
        tests.append(test(f'constraint:{c["id"]}', c['description'] + f' ({c["field"]} = {c["other"]})',
                          [op(oid, message_operations=[save]),
                           op(tid, [{'in': SECTION[floc], 'check regex': value(f, floc), 'is': var,
                                     'use variable': True}])]))
    # absentIfViolated (C7) is not expressible in MIG-L: see README.md

suite = {'test suite': {'name': 'OIDC code flow, confidential client: reference-model requirements (passive)',
                        'description': 'One passive test per requirement of reference-oidc-code-confidential.json '
                                       'that MIG-L can express; test name = MSC Checker deviation code.'},
         'tests': tests}
json.dump({'message_types': MSG_TYPES}, open(os.path.join(HERE, 'msg_def.json'), 'w'), indent=1)
json.dump(suite, open(os.path.join(HERE, 'oidc-profile-suite.json'), 'w'), indent=1)
print(len(tests), 'tests')
