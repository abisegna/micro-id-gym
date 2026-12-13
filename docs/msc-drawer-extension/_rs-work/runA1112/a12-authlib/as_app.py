#!/usr/bin/env python3
"""Minimal Authlib authorization server exposing the RFC 7523 JWT-bearer grant.

Reconstruction of GHSA-fch4-3c6x-j4gc: the deployment does NOT implement
get_audiences() (the default, documented-vulnerable configuration). In the affected
release (authlib < 1.9.0) verify_claims then checks only that an `aud` claim is
present, so an assertion whose aud is some other value is accepted and an access
token is issued. The fix (1.9.0) rejects an assertion when no audiences are
configured. The signing key is the local IdP's; the AS trusts that one issuer/key.

Env: AS_PORT, IDP_JWKS (URL), AS_ID (the audience the AS identifies itself with).
"""
import os, sys, json, time, urllib.request
from flask import Flask, jsonify
from authlib.integrations.flask_oauth2 import AuthorizationServer
from authlib.oauth2.rfc7523 import JWTBearerGrant

AS_PORT = int(os.environ['AS_PORT'])
IDP_JWKS = os.environ['IDP_JWKS']
IDP_ISS = os.environ['IDP_ISS']
AS_ID = os.environ['AS_ID']

# fetch the trusted issuer public JWK once at startup
_jwk = json.load(urllib.request.urlopen(IDP_JWKS))['keys'][0]


class Client:
    client_id = 'jwt-bearer-client'
    def check_grant_type(self, gt):
        return True
    def get_client_id(self):
        return self.client_id
    def get_allowed_scope(self, scope):
        return scope or ''


class MyJWTBearerGrant(JWTBearerGrant):
    def resolve_issuer_client(self, issuer):
        return Client() if issuer == IDP_ISS else None
    def resolve_client_public_key(self, client):
        return dict(_jwk)
    def authenticate_user(self, subject):
        return {'sub': subject}
    def has_granted_permission(self, client, user):
        return True
    # NOTE: get_audiences() intentionally NOT overridden (default -> [] ).


def save_token(token, request):
    pass


app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(16).hex()
server = AuthorizationServer(app, query_client=lambda cid: Client(), save_token=save_token)
server.register_grant(MyJWTBearerGrant)


@app.route('/token', methods=['POST'])
def token():
    return server.create_token_response()


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=AS_PORT, threaded=True)
