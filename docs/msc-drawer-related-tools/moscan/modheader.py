"""The ModHeader step of MoScan's README: the attacker's browser sends the header 'longming' on every request."""
def request(flow):
    flow.request.headers["longming"] = "1"
