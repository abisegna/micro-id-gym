import json, sys, os, base64, time
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import jwt
HERE=os.path.dirname(os.path.abspath(__file__))
KID="shared-kid"
def keypath(name): return os.path.join(HERE,'key-%s.pem'%name)
def load_or_make(name):
    p=keypath(name)
    if not os.path.exists(p):
        k=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        open(p,'wb').write(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    return serialization.load_pem_private_key(open(p,'rb').read(),None)
def b64u(n):
    b=n.to_bytes((n.bit_length()+7)//8,'big'); return base64.urlsafe_b64encode(b).rstrip(b'=').decode()
def jwks(name):
    pub=load_or_make(name).public_key().public_numbers()
    return {"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":KID,"n":b64u(pub.n),"e":b64u(pub.e)}]}
def mint(signer, issuer, aud, expired=False):
    now=int(time.time())
    claims={"iss":issuer,"aud":aud,"sub":"user@example.test","scope":"openid",
            "iat":now,"exp":now-3600 if expired else now+3600}
    return jwt.encode(claims,load_or_make(signer),algorithm="RS256",headers={"kid":KID})
if __name__=='__main__':
    cmd=sys.argv[1]
    if cmd=='jwks': print(json.dumps(jwks(sys.argv[2])))
    elif cmd=='mint':
        # mint <signer-key> <issuer> <aud> [expired]
        print(mint(sys.argv[2],sys.argv[3],sys.argv[4],len(sys.argv)>5 and sys.argv[5]=='1'))
