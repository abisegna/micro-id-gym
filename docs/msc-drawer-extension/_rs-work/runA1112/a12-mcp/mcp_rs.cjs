// Minimal MCP resource server exercising @modelcontextprotocol/express requireBearerAuth.
// Reconstruction of GHSA-rvq5-wwqv-78pq: the app passes expectedResource (its own RFC 8707
// resource id). On the affected release (express 2.0.1 + server 2.2.0) the express wrapper
// does not forward expectedResource and the server has no audience check, so a token minted
// for another resource is accepted; the fix (express 2.0.2 + server 2.3.0) forwards and
// enforces it. The verifier checks only the JWT signature + expiry and reports resource = aud.
const express = require('express');
const { requireBearerAuth } = require('@modelcontextprotocol/express');
const { createRemoteJWKSet, jwtVerify } = require('jose');

const PORT = parseInt(process.env.RS_PORT, 10);
const JWKS = createRemoteJWKSet(new URL(process.env.IDP_JWKS));
const RS_RESOURCE = process.env.RS_RESOURCE;

const verifier = {
  async verifyAccessToken(token) {
    const { payload } = await jwtVerify(token, JWKS); // signature + exp only; no aud option
    let resource;
    try { if (payload.aud) resource = new URL(Array.isArray(payload.aud) ? payload.aud[0] : payload.aud); } catch (e) {}
    return { token, clientId: payload.sub || 'client', scopes: [], expiresAt: payload.exp, resource, extra: {} };
  }
};

const app = express();
app.get('/mcp',
  requireBearerAuth({ verifier, expectedResource: new URL(RS_RESOURCE) }),
  (req, res) => res.status(200).send('resource-served'));
app.listen(PORT, '127.0.0.1', () => console.log('mcp rs on ' + PORT));
