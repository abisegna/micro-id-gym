// OIDC Client built on Passport with the passport-openidconnect strategy (Node.js). The strategy builds the
// authorization request, checks the state, and sends the token request; this file only routes /login and /cb.
import express from 'express';
import session from 'express-session';
import passport from 'passport';
import OpenIDConnectStrategy from 'passport-openidconnect';
import crypto from 'node:crypto';

const KC = 'http://localhost:8080/realms/msc-study';
passport.use(new OpenIDConnectStrategy({
  issuer: KC, authorizationURL: KC + '/protocol/openid-connect/auth', tokenURL: KC + '/protocol/openid-connect/token',
  userInfoURL: KC + '/protocol/openid-connect/userinfo', clientID: 'msc-rp', clientSecret: process.env.CLIENT_SECRET,
  callbackURL: 'http://localhost:5050/cb', scope: ['profile'],
}, (issuer, profile, done) => done(null, { id: profile.id })));
passport.serializeUser((u, done) => done(null, u));
passport.deserializeUser((u, done) => done(null, u));
const app = express();
app.use(session({ secret: crypto.randomBytes(24).toString('hex'), resave: false, saveUninitialized: true }));
app.use(passport.session());
app.get('/', (req, res) => res.send('<p>Passport Client. <a href="/login">Log in</a></p>'));
app.get('/login', passport.authenticate('openidconnect'));
app.get('/cb', (req, res, next) => passport.authenticate('openidconnect', (err, user, info) => {
  if (err || !user) return res.status(400).send(`<p>Callback rejected by the library (${err ? err.name : 'no user'}).</p>`);
  res.send('<p>Login completed.</p>');
})(req, res, next));
app.listen(5050, '0.0.0.0');
