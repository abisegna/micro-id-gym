import base64, json, os
from flask import Flask, request, redirect, session, Response
from saml2 import BINDING_HTTP_POST
from saml2.client import Saml2Client
from saml2.config import SPConfig

app = Flask(__name__)
app.secret_key = os.urandom(16)
ACS_URL = "https://example.org/acs/post"
SP_ENTITY = "urn:mace:example.com:saml:roland:sp"
PORT = int(os.environ.get("PORT", "9964"))
IDP_MD = "/app/idp_meta.xml"

def client():
    conf = SPConfig()
    conf.load({
        "entityid": SP_ENTITY,
        "service": {"sp": {
            "endpoints": {"assertion_consumer_service": [(ACS_URL, BINDING_HTTP_POST)]},
            "allow_unsolicited": True,
            "authn_requests_signed": False,
            "want_assertions_signed": True,
            "want_response_signed": False,
            "name_id_format": "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        }},
        "metadata": {"local": [IDP_MD]},
        "key_file": "/app/sp.key", "cert_file": "/app/sp.crt",
        "xmlsec_binary": "/usr/bin/xmlsec1",
        "allow_unknown_attributes": True,
        "accepted_time_diff": 10**9,
    })
    return Saml2Client(config=conf)

@app.route("/login")
def login():
    reqid, info = client().prepare_for_authenticate(relay_state="/app")
    session["outstanding"] = reqid
    loc = dict(info["headers"])["Location"]
    return redirect(loc)

@app.route("/acs", methods=["POST"])
def acs():
    try:
        resp = client().parse_authn_request_response(request.form["SAMLResponse"], BINDING_HTTP_POST, outstanding=None)
    except Exception as e:
        return Response("SAML rejected: %s: %s" % (type(e).__name__, e), status=401, mimetype="text/plain")
    if resp is None:
        return Response("SAML rejected: no valid response", status=401, mimetype="text/plain")
    nameid = resp.get_subject()
    session["user"] = nameid.text if nameid is not None else "unknown"
    return redirect("/app")

@app.route("/app")
def app_page():
    if session.get("user"):
        return Response(json.dumps({"authenticated":"True","username":session["user"]}), mimetype="application/json")
    return Response(json.dumps({"authenticated":"False"}), status=401, mimetype="application/json")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT, threaded=True)
