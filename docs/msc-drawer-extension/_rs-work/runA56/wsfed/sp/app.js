'use strict'
// WS-Federation SP on passport-wsfed-saml2 (protocol 'wsfed', passive requestor). The release under test is mounted as
// node_modules (affected 4.6.3 / fixed 4.6.4). /login starts the sign-in (redirect to the IdP with wa=wsignin1.0);
// /acs is the wreply that consumes the posted wresult token; /app names the account the SP serves as JSON (field
// "username"), so the application-level outcome is observable.
const express = require('express')
const session = require('express-session')
const passport = require('passport')
const { Strategy } = require('passport-wsfed-saml2')
const WTREALM = process.env.WTREALM
const IDP = process.env.IDP_WSFED
const ACS = process.env.ACS
const strategy = new Strategy({
  protocol: 'wsfed', realm: WTREALM,
  identityProviderUrl: IDP, wreply: ACS, recipientUrl: ACS,
  cert: process.env.IDP_CERT                 // base64 DER of the IdP signing certificate
}, function (profile, done) {
  const id = profile && (profile['http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier'] || profile.nameID || profile.email) || 'user'
  return done(null, { id: String(id) })
})
passport.use(strategy)
passport.serializeUser((u, d) => d(null, u))
passport.deserializeUser((u, d) => d(null, u))
const app = express()
app.use(express.urlencoded({ extended: false, limit: '2mb' }))
app.use(session({ secret: process.env.APP_SECRET || 'x', resave: false, saveUninitialized: true }))
app.use(passport.initialize())
app.use(passport.session())
app.get('/login', passport.authenticate('wsfed-saml2'))
app.post('/acs', (req, res, next) => {
  passport.authenticate('wsfed-saml2', (err, user, info) => {
    if (err || !user) return res.status(401).send('access rejected: ' + (err && err.message || (info && (info.message || JSON.stringify(info))) || 'no user'))
    req.login(user, (e) => { if (e) return res.status(401).send('login error'); return res.redirect('/app') })
  })(req, res, next)
})
app.get('/app', (req, res) => res.json(req.isAuthenticated()
  ? { authenticated: 'True', username: String(req.user.id) } : { authenticated: 'False' }))
app.listen(Number(process.env.PORT || 10041), '0.0.0.0', () => console.log('wsfed SP on ' + (process.env.PORT || 10041)))
