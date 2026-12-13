import base64, zlib, sys, os, time, uuid, http.server, urllib.parse, hashlib
from lxml import etree
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography import x509
from cryptography.x509.oid import NameOID
import datetime
from signxml import XMLSigner, methods

HERE=os.path.dirname(os.path.abspath(__file__))
NS={'samlp':'urn:oasis:names:tc:SAML:2.0:protocol','saml':'urn:oasis:names:tc:SAML:2.0:assertion',
    'ds':'http://www.w3.org/2000/09/xmldsig#'}
BEARER='urn:oasis:names:tc:SAML:2.0:cm:bearer'
HOK='urn:oasis:names:tc:SAML:2.0:cm:holder-of-key'

def key_cert(name):
    kp=os.path.join(HERE,'idpkey-%s.pem'%name); cp=os.path.join(HERE,'idpcert-%s.pem'%name)
    if not os.path.exists(kp):
        k=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        now=datetime.datetime.utcnow()
        cert=(x509.CertificateBuilder()
              .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'mini-idp-%s'%name)]))
              .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'mini-idp-%s'%name)]))
              .public_key(k.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now-datetime.timedelta(days=1))
              .not_valid_after(now+datetime.timedelta(days=3650))
              .sign(k,hashes.SHA256()))
        open(kp,'wb').write(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.TraditionalOpenSSL,serialization.NoEncryption()))
        open(cp,'wb').write(cert.public_bytes(serialization.Encoding.PEM))
    key=open(kp,'rb').read(); cert=open(cp,'rb').read()
    return key, cert

def cert_der_fp(name):
    _,cert=key_cert(name)
    c=x509.load_pem_x509_certificate(cert)
    der=c.public_bytes(serialization.Encoding.DER)
    return der, hashlib.sha256(der).hexdigest()

def parse_authnrequest(saml_request_b64):
    raw=zlib.decompress(base64.b64decode(saml_request_b64),-15)
    root=etree.fromstring(raw)
    rid=root.get('ID')
    acs=root.get('AssertionConsumerServiceURL')
    iss=root.findtext('saml:Issuer',namespaces=NS)
    return rid, acs, iss

def build_response(name, mode, req_id, acs, sp_entity):
    key,cert=key_cert(name)
    entity='http://localhost:%s/mini-idp/%s'%(os.environ.get('IDP_PORT','12581'),name)
    now=datetime.datetime.utcnow()
    iso=lambda d: d.strftime('%Y-%m-%dT%H:%M:%SZ')
    nby=iso(now-datetime.timedelta(minutes=5)); noa=iso(now+datetime.timedelta(minutes=5))
    aid='_a'+uuid.uuid4().hex; rid='_r'+uuid.uuid4().hex; sid='_s'+uuid.uuid4().hex
    method=HOK if mode=='hok' else BEARER
    # holder-of-key requires a KeyInfo in SubjectConfirmationData; include a minimal one for hok
    scd_extra=''
    assertion_xml=(
      '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" '
      'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
      'ID="%s" Version="2.0" IssueInstant="%s">'
      '<saml:Issuer>%s</saml:Issuer>'
      '<saml:Subject>'
      '<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">samltester</saml:NameID>'
      '<saml:SubjectConfirmation Method="%s">'
      '<saml:SubjectConfirmationData InResponseTo="%s" Recipient="%s" NotOnOrAfter="%s"/>'
      '</saml:SubjectConfirmation>'
      '</saml:Subject>'
      '<saml:Conditions NotBefore="%s" NotOnOrAfter="%s">'
      '<saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction>'
      '</saml:Conditions>'
      '<saml:AuthnStatement AuthnInstant="%s" SessionIndex="%s">'
      '<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>'
      '</saml:AuthnStatement>'
      '</saml:Assertion>'
    ) % (aid, iso(now), entity, method, req_id, acs, noa, nby, noa, sp_entity, iso(now), sid)
    assertion=etree.fromstring(assertion_xml.encode())
    signed=sign_enveloped(assertion, aid, key, cert, 'saml')
    resp_el=etree.fromstring((
      '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
      'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" '
      'ID="%s" Version="2.0" IssueInstant="%s" Destination="%s" InResponseTo="%s">'
      '<saml:Issuer>%s</saml:Issuer>'
      '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
      '</samlp:Response>') % (rid, iso(now), acs, req_id, entity))
    resp_el.append(signed)
    resp_signed=sign_enveloped(resp_el, rid, key, cert, 'saml')
    return etree.tostring(resp_signed).decode()

def sign_enveloped(el, ref_id, key, cert, issuer_prefix):
    signer=XMLSigner(method=methods.enveloped, signature_algorithm='rsa-sha256',
                     digest_algorithm='sha256', c14n_algorithm='http://www.w3.org/2001/10/xml-exc-c14n#')
    signed=signer.sign(el, key=key, cert=cert, reference_uri='#'+ref_id)
    sig=signed.find('ds:Signature',namespaces=NS); signed.remove(sig)
    issuer_el=signed.find(issuer_prefix+':Issuer',namespaces=NS)
    issuer_el.addnext(sig)
    return signed

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        u=urllib.parse.urlparse(s.path); q=urllib.parse.parse_qs(u.query)
        if u.path.rstrip('/')=='' or u.path=='/health':
            s.send_response(200); s.end_headers(); s.wfile.write(b'ok'); return
        if u.path!='/sso':
            s.send_response(404); s.end_headers(); return
        name=q.get('as',['idp1'])[0]; mode=q.get('mode',['bearer'])[0]
        sr=q.get('SAMLRequest',[''])[0]; relay=q.get('RelayState',[''])[0]
        req_id, acs, sp_iss=parse_authnrequest(sr)
        if not acs: acs=sp_iss+'/Acs'
        resp=build_response(name, mode, req_id, acs, sp_iss)
        b64=base64.b64encode(resp.encode()).decode()
        form=('<html><body onload="document.forms[0].submit()">'
              '<form method="POST" action="%s">'
              '<input type="hidden" name="SAMLResponse" value="%s"/>'
              '<input type="hidden" name="RelayState" value="%s"/>'
              '</form></body></html>') % (acs, b64, urllib.parse.quote(relay))
        body=form.encode()
        s.send_response(200); s.send_header('Content-Type','text/html'); s.send_header('Content-Length',str(len(body))); s.end_headers(); s.wfile.write(body)
    def log_message(s,*a): pass

if __name__=='__main__':
    cmd=sys.argv[1]
    if cmd=='cert':  # cert <name> <out.cer(DER)>
        der,fp=cert_der_fp(sys.argv[2]); open(sys.argv[3],'wb').write(der); print('fp',fp)
    elif cmd=='serve':  # serve <port>
        os.environ['IDP_PORT']=sys.argv[2]
        http.server.HTTPServer(('0.0.0.0',int(sys.argv[2])),H).serve_forever()
