'use strict'
// SAML 2.0 SP on passport-saml (SP-initiated, HTTP-POST Response). signature verification ON; the SP trusts
// the IdP's top-level (Response) signature (wantAssertionsSigned:false) -- a normal passport-saml deployment.
// The ONLY difference between the two deployments is the passport-saml release (xmldom pinned 0.7.5).
// /app names the signed-in account as JSON so the MSC Logger records it (field "username").
const express = require('express')
const session = require('express-session')
const passport = require('passport')
const { Strategy } = require('@node-saml/passport-saml')
const PORT = Number(process.env.PORT || 9980)
const CID = process.env.CID
const ACS = 'http://localhost:' + PORT + '/acs'
const strategy = new Strategy({
  callbackUrl: ACS, entryPoint: process.env.IDP_SSO, issuer: CID,
  cert: process.env.IDP_CERT, audience: CID,
  wantAssertionsSigned: false, validateInResponseTo: 'never', acceptedClockSkewMs: 300000
}, function (profile, done) {
  return done(null, { id: profile && (profile.nameID || profile.nameID) })
})
passport.use(strategy)
passport.serializeUser((u, d) => d(null, u))
passport.deserializeUser((u, d) => d(null, u))
const app = express()
app.use(express.urlencoded({ extended: false, limit: '5mb' }))
app.use(session({ secret: process.env.APP_SECRET || 'x', resave: false, saveUninitialized: true }))
app.use(passport.initialize())
app.use(passport.session())
app.get('/login', passport.authenticate('saml'))
app.post('/acs', (req, res, next) => {
  passport.authenticate('saml', (err, user) => {
    if (err || !user) return res.status(401).send('access rejected: ' + (err && err.message || 'no user'))
    req.login(user, (e) => { if (e) return res.status(401).send('login error'); return res.redirect('/app') })
  })(req, res, next)
})
app.get('/app', (req, res) => res.json(req.isAuthenticated()
  ? { authenticated: 'True', username: String(req.user.id) } : { authenticated: 'False' }))
app.listen(PORT, '0.0.0.0', () => console.log('SP listening on ' + PORT))
