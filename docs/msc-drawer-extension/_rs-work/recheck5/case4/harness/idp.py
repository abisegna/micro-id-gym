import os, base64, zlib
from flask import Flask, request, Response
from saml2 import BINDING_HTTP_REDIRECT, BINDING_HTTP_POST
from saml2.server import Server
from saml2.config import IdPConfig
from saml2.saml import NameID, NAMEID_FORMAT_PERSISTENT
from saml2.authn_context import PASSWORD
from saml2.xmldsig import SIG_RSA_SHA256, DIGEST_SHA256
import datetime

PORT = int(os.environ.get("PORT","18088"))
ACS_REAL = os.environ["ACS_REAL"]   # real SP acs URL the browser posts to
app = Flask(__name__)

def idp():
    conf = IdPConfig()
    conf.load({
        "entityid": "urn:mace:example.com:saml:roland:idp",
        "service": {"idp": {
            "endpoints": {"single_sign_on_service": [("http://localhost:%d/sso"%PORT, BINDING_HTTP_REDIRECT)]},
            "name_id_format": [NAMEID_FORMAT_PERSISTENT],
            "sign_response": False, "sign_assertion": True,
        }},
        "metadata": {"local": ["/app/sp_meta.xml"]},
        "key_file": "/app/idp.key", "cert_file": "/app/idp.crt",
        "xmlsec_binary": "/usr/bin/xmlsec1",
    })
    return Server(config=conf)

@app.route("/sso")
def sso():
    sr = request.args["SAMLRequest"]; relay = request.args.get("RelayState","/app")
    server = idp()
    pr = server.parse_authn_request(sr, BINDING_HTTP_REDIRECT)
    areq = pr.message
    nid = NameID(text="name-id", format=NAMEID_FORMAT_PERSISTENT)
    resp = server.create_authn_response(
        identity={}, in_response_to=areq.id,
        destination="https://example.org/acs/post",
        sp_entity_id="urn:mace:example.com:saml:roland:sp",
        name_id=nid, sign_assertion=True, sign_response=True,
        authn={"class_ref": PASSWORD, "authn_instant": int(datetime.datetime.utcnow().timestamp())},
        sign_alg=SIG_RSA_SHA256, digest_alg=DIGEST_SHA256)
    enc = base64.b64encode(str(resp).encode()).decode()
    html = ('<html><body onload="document.forms[0].submit()"><form method="post" action="%s">'
            '<input type="hidden" name="SAMLResponse" value="%s"/>'
            '<input type="hidden" name="RelayState" value="%s"/></form></body></html>' % (ACS_REAL, enc, relay))
    return Response(html, mimetype="text/html")

@app.route("/idp-cert")
def cert():
    return Response(open("/app/idp.crt").read(), mimetype="text/plain")

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT, threaded=True)
