"""Converts one MSC Logger trace (events.jsonl) into the messages file read by MigtOffline.

Usage: python3 events_to_http.py <events.jsonl> [<out.json>]      (stdout if no output path)

The messages file is a JSON object {"source": ..., "messages": [...]}; each message is one HTTP exchange as Burp
would store it: {"index", "protocol", "host", "port", "url", "request", "response", "trace_events"}, where request
and response are the raw HTTP messages (CRLF line endings) or null. "trace_events" lists the ids and labels of the
events used, for human inspection only: MigtOffline never reads it, so MIG-T sees only HTTP.

Reconstruction choices (all independent of the expected deviations; only the trace and the run configuration are
read):
1. Hosts. Each party is mapped to a host with the "endpoints" of the trace's config.json (same folder as the
   trace) when present, else of config/oidc-keycloak.json, the configuration used for the runs: AS ->
   localhost:8080, Client -> localhost:5050. Scheme http (the runs are plain HTTP; the TLS runs are not in the
   comparison). A request is sent to the host of its dst party.
2. Pairing. Events are taken in capture order. A request event (http "METHOD /path") opens an exchange; a response
   event (http "STATUS" or "STATUS -> URL") closes the oldest open exchange whose request went in the opposite
   direction (request src == response dst and request dst == response src), as on an HTTP/1.1 connection. A
   response with no such open request (possible only in reordered or inserted traces) becomes an exchange with no
   request; a request never answered becomes an exchange with no response. Exchanges are listed in the order of
   their first event, which is the order of Burp's proxy history.
3. Request. Request line "METHOD /path?query HTTP/1.1" with the path of the event's http field and the parameters
   recorded with location "query", in recorded order, percent-encoded (RFC 3986 unreserved characters kept,
   space as %20). Headers: Host, then the parameters recorded with location "header" as "Name: value". Parameters
   recorded with location "body" form an application/x-www-form-urlencoded body (same encoding); "json body"
   parameters (none occur in requests) would form a JSON body. Content-Type and Content-Length are added when
   there is a body. Parameters not recorded by the logger (e.g. the login form's username and password, cookies,
   User-Agent) are not reconstructed: MSC Checker does not see them either.
4. Response. Status line "HTTP/1.1 STATUS Reason". For "STATUS -> URL", a Location header with the URL followed by
   the parameters recorded with location "location query" (same encoding). Then the "header" parameters, and a
   JSON object with the "json body" parameters (all values as JSON strings, as recorded; e.g. expires_in "300")
   with Content-Type: application/json. Content-Length always.
5. Values are copied as recorded, tags for secret values included (e.g. "Basic ..."). Parameters recorded with
   location "id token" (claims decoded from the ID Token by the logger, absent in the 316 traces of the
   comparison) are not HTTP fields and are not emitted: the ID Token itself is in the JSON body.
6. The fields "label", "genericLabel", "anomalous" and "anomalies" of the events are not used to build the HTTP
   messages.
"""
import json, os, sys
from urllib.parse import quote

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
DEFAULT_CONFIG = os.path.join(ROOT, 'config', 'oidc-keycloak.json')
REASON = {200: 'OK', 201: 'Created', 204: 'No Content', 302: 'Found', 303: 'See Other', 400: 'Bad Request',
          401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 500: 'Internal Server Error', 502: 'Bad Gateway'}


def hosts_for(trace_path):
    cfg_path = os.path.join(os.path.dirname(os.path.abspath(trace_path)), 'config.json')
    if not (os.path.exists(cfg_path) and 'endpoints' in json.load(open(cfg_path))):
        cfg_path = DEFAULT_CONFIG
    hosts = {}
    for ep in json.load(open(cfg_path))['endpoints']:
        hosts.setdefault(ep['actor'], ep['host'])
    return hosts


def enc(v):
    return quote(str(v), safe='-._~')


def params(md, loc):
    return [(k, v['value']) for k, v in md.items() if v.get('location') == loc]


def is_request(e):
    return not e['http'].split(' ')[0].isdigit()


def build_request(e, hosts):
    md = e.get('metadata', {})
    method, path = e['http'].split(' ', 1)
    path = path.strip()
    q = params(md, 'query')
    target = path + (('&' if '?' in path else '?') + '&'.join(f'{k}={enc(v)}' for k, v in q) if q else '')
    host = hosts.get(e['dst'], e['dst'])
    lines = [f'{method} {target} HTTP/1.1', f'Host: {host}']
    lines += [f'{k}: {v}' for k, v in params(md, 'header')]
    body, ctype = '', None
    form, js = params(md, 'body'), params(md, 'json body')
    if form:
        body, ctype = '&'.join(f'{k}={enc(v)}' for k, v in form), 'application/x-www-form-urlencoded'
    elif js:
        body, ctype = json.dumps(dict(js), separators=(',', ':')), 'application/json'
    if body:
        lines += [f'Content-Type: {ctype}', f'Content-Length: {len(body.encode())}']
    raw = '\r\n'.join(lines) + '\r\n\r\n' + body
    h, _, p = host.partition(':')
    return raw, dict(protocol='http', host=h, port=int(p) if p else 80, url=f'http://{host}{target}')


def build_response(e):
    md = e.get('metadata', {})
    status, _, loc = e['http'].partition('->')
    code = int(status.strip())
    lines = [f'HTTP/1.1 {code} {REASON.get(code, "")}'.rstrip()]
    if loc.strip():
        url = loc.strip()
        lq = params(md, 'location query')
        if lq:
            url += ('&' if '?' in url else '?') + '&'.join(f'{k}={enc(v)}' for k, v in lq)
        lines.append(f'Location: {url}')
    lines += [f'{k}: {v}' for k, v in params(md, 'header')]
    js, form = params(md, 'json body'), params(md, 'body')
    body = ''
    if js:
        body = json.dumps(dict(js), separators=(',', ':'))
        lines.append('Content-Type: application/json')
    elif form:
        body = '&'.join(f'{k}={enc(v)}' for k, v in form)
        lines.append('Content-Type: application/x-www-form-urlencoded')
    lines.append(f'Content-Length: {len(body.encode())}')
    return '\r\n'.join(lines) + '\r\n\r\n' + body


def convert(trace_path):
    hosts = hosts_for(trace_path)
    events = [json.loads(l) for l in open(trace_path) if l.strip()]
    exchanges = []   # each: dict(pos, req_event, resp_event)
    open_ = []
    for pos, e in enumerate(events):
        if is_request(e):
            x = dict(pos=pos, req=e, resp=None)
            exchanges.append(x)
            open_.append(x)
        else:
            x = next((x for x in open_ if x['req']['src'] == e['dst'] and x['req']['dst'] == e['src']), None)
            if x is not None:
                x['resp'] = e
                open_.remove(x)
            else:
                exchanges.append(dict(pos=pos, req=None, resp=e))
    exchanges.sort(key=lambda x: x['pos'])
    out = []
    for i, x in enumerate(exchanges):
        m = dict(index=i, protocol=None, host=None, port=None, url=None, request=None, response=None)
        if x['req'] is not None:
            raw, info = build_request(x['req'], hosts)
            m.update(info, request=raw)
        if x['resp'] is not None:
            m['response'] = build_response(x['resp'])
        m['trace_events'] = [f"{e['id']}:{e['label']}" if 'id' in e else e['label']
                             for e in (x['req'], x['resp']) if e is not None]
        out.append(m)
    return dict(source=os.path.abspath(trace_path), messages=out)


if __name__ == '__main__':
    res = convert(sys.argv[1])
    s = json.dumps(res, indent=1)
    if len(sys.argv) > 2:
        open(sys.argv[2], 'w').write(s)
    else:
        print(s)
