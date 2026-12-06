// OIDC Client built on express-openid-connect (Node.js). The middleware provides /login and the callback, checks
// state and nonce, sends the token request, and validates the ID Token; this file only configures it.
import express from 'express';
import eoc from 'express-openid-connect';
import crypto from 'node:crypto';

const app = express();
app.use(eoc.auth({
  issuerBaseURL: 'http://localhost:8080/realms/msc-study', baseURL: 'http://localhost:5050', clientID: 'msc-rp',
  clientSecret: process.env.CLIENT_SECRET, secret: crypto.randomBytes(32).toString('hex'), authRequired: false,
  idpLogout: false, routes: { login: '/login', callback: '/cb' },
  authorizationParams: { response_type: 'code', scope: 'openid profile' },
  session: { cookie: { secure: false } },
}));
app.get('/', (req, res) => res.send(req.oidc.isAuthenticated() ? '<p>Login completed.</p>' : '<p>express-openid-connect Client. <a href="/login">Log in</a></p>'));
app.listen(5050, '0.0.0.0');
