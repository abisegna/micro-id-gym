"""Adapter loaded after Bulwark's monitor_idp.py: restores the token request (see pre.py) unless the monitor answered it."""


def request(flow):
    saved = flow.metadata.get('bulwark_adapter')
    if saved and flow.response is None:
        flow.request.method, flow.request.path, flow.request.raw_content = saved[0], saved[1], saved[2]
        if saved[3]: flow.request.headers['content-type'] = saved[3]
        print('adapter: token request restored (POST) and forwarded to the server')
    elif saved:
        print('adapter: token request answered by the monitor, not forwarded; status', flow.response.status_code)
