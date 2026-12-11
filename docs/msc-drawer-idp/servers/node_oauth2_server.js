// Minimal authorization server with @node-oauth/oauth2-server, as its documentation shows (an in-memory model,
// OAuth2Server.Request/Response wrapped around Express, oauth.authorize() and oauth.token()). The release under test is
// the one installed under NODE_PATH (.deps/oauth2-server-<release>/node_modules). The library has no login page: the
// authenticateHandler returns the test user, i.e. the browser is logged in. Same file for both releases.
// Env: PORT, REDIRECT_URIS (comma separated), CLIENT_ID, CLIENT_SECRET (test values set by the eval script).
const express = require('express');
const OAuth2Server = require('@node-oauth/oauth2-server');
const { Request, Response } = OAuth2Server;

const PORT = parseInt(process.env.PORT || '5130', 10);
if (!process.env.CLIENT_SECRET && !process.env.MSC_TEST_SECRET) throw new Error('set MSC_TEST_SECRET (see docs/msc_test_env.py)');
const client = {
  id: process.env.CLIENT_ID || 'msc-idp-client',
  secret: process.env.CLIENT_SECRET || process.env.MSC_TEST_SECRET,
  redirectUris: (process.env.REDIRECT_URIS || 'http://localhost:5131/cb').split(','),
  grants: ['authorization_code', 'refresh_token'],
};
const user = { id: 'alice' };
const codes = new Map(); const tokens = new Map();

const model = {
  async getClient(id, secret) {
    if (id !== client.id) return null;
    if (secret !== null && secret !== undefined && secret !== client.secret) return null;
    return client;
  },
  async saveAuthorizationCode(code, c, u) {
    const rec = { ...code, client: c, user: u };
    codes.set(code.authorizationCode, rec);
    return rec;
  },
  async getAuthorizationCode(authorizationCode) { return codes.get(authorizationCode) || null; },
  async revokeAuthorizationCode(code) { return codes.delete(code.authorizationCode); },
  async saveToken(token, c, u) {
    const rec = { ...token, client: c, user: u };
    tokens.set(token.accessToken, rec);
    return rec;
  },
  async getAccessToken(t) { return tokens.get(t) || null; },
  async validateScope(u, c, scope) { return scope && scope.length ? scope : ['read']; },
  async verifyScope() { return true; },
};

const oauth = new OAuth2Server({ model, allowEmptyState: false, accessTokenLifetime: 3600 });
const app = express();
app.use(express.urlencoded({ extended: false }));

function send(res, response) {
  if (response.status === 302 && response.headers.location) return res.redirect(302, response.headers.location);
  res.set(response.headers); res.status(response.status).send(response.body);
}

app.get('/', (req, res) => res.send('node-oauth2-server AS'));
app.all('/authorize', async (req, res) => {
  const request = new Request(req); const response = new Response(res);
  try {
    await oauth.authorize(request, response, { authenticateHandler: { handle: () => user } });
    send(res, response);
  } catch (e) {
    if (response.status === 302 && response.headers.location) return send(res, response);
    res.status(e.code || 500).json({ error: e.name, error_description: e.message });
  }
});
app.post('/token', async (req, res) => {
  const request = new Request(req); const response = new Response(res);
  try {
    await oauth.token(request, response);
    send(res, response);
  } catch (e) {
    res.status(e.code || 500).json({ error: e.name, error_description: e.message });
  }
});

app.listen(PORT, '127.0.0.1', () => console.log('listening on', PORT));
