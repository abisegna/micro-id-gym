// OIDC Client built on openid-client (Node.js). The library discovers the IdP, builds the authorization request,
// checks state and nonce, sends the token request, and validates the ID Token; this file only routes /login and /cb.
import express from 'express';
import session from 'express-session';
import * as client from 'openid-client';
import crypto from 'node:crypto';

const SECRET = process.env.CLIENT_SECRET;
const REDIRECT = 'http://localhost:5050/cb';
const config = await client.discovery(new URL('http://localhost:8080/realms/msc-study'), 'msc-rp', SECRET,
  client.ClientSecretBasic(SECRET), { execute: [client.allowInsecureRequests] });
const app = express();
app.use(session({ secret: crypto.randomBytes(24).toString('hex'), resave: false, saveUninitialized: true }));
app.get('/', (req, res) => res.send('<p>openid-client Client. <a href="/login">Log in</a></p>'));
app.get('/login', (req, res) => {
  const state = client.randomState(), nonce = client.randomNonce();
  req.session.oidc = { state, nonce };
  res.redirect(client.buildAuthorizationUrl(config, { redirect_uri: REDIRECT, scope: 'openid profile', state, nonce }).href);
});
app.get('/cb', async (req, res) => {
  try {
    const t = await client.authorizationCodeGrant(config, new URL(req.originalUrl, 'http://localhost:5050'),
      { expectedState: req.session.oidc?.state, expectedNonce: req.session.oidc?.nonce, idTokenExpected: true });
    res.send(`<p>Login completed (id_token=${t.id_token ? 'yes' : 'no'}).</p>`);
  } catch (e) {
    res.status(400).send(`<p>Callback rejected by the library (${e.name}).</p>`);
  }
});
app.listen(5050, '0.0.0.0');
