'use strict'
// Minimal SAML 2.0 SP built directly on @node-saml/node-saml (HTTP-POST Response, SP-initiated).
// signature verification ON: the IdP signs the Response and the Assertion; this SP trusts the
// Response (top-level) signature (wantAssertionsSigned:false) -- a normal node-saml deployment.
// The ONLY difference between the two deployments is the @node-saml/node-saml release (xmldom pinned 0.8.2).
// /app names the signed-in account as JSON so the MSC Logger records it (field "username").
const express = require('express')
const session = require('express-session')
const { SAML } = require('@node-saml/node-saml')
const PORT = Number(process.env.PORT || 9980)
const CID = process.env.CID
const ACS = 'http://localhost:' + PORT + '/acs'
const opts = {
  callbackUrl: ACS, entryPoint: process.env.IDP_SSO, issuer: CID,
  cert: process.env.IDP_CERT, idpCert: process.env.IDP_CERT, audience: CID,
  wantAssertionsSigned: false, validateInResponseTo: 'never', acceptedClockSkewMs: 300000
}
const saml = new SAML(opts)
const app = express()
app.use(express.urlencoded({ extended: false, limit: '5mb' }))
app.use(session({ secret: process.env.APP_SECRET || 'x', resave: false, saveUninitialized: true }))
app.get('/login', async (req, res) => {
  try { res.redirect(await saml.getAuthorizeUrlAsync('app', undefined, {})) }
  catch (e) { res.status(500).send('login-init error: ' + e.message) }
})
app.post('/acs', async (req, res) => {
  try {
    const { profile } = await saml.validatePostResponseAsync(req.body)
    req.session.user = profile && profile.nameID
    res.redirect('/app')
  } catch (e) { res.status(401).send('access rejected: ' + (e && e.message || 'no user')) }
})
app.get('/app', (req, res) => res.json(req.session.user
  ? { authenticated: 'True', username: String(req.session.user) } : { authenticated: 'False' }))
app.listen(PORT, '0.0.0.0', () => console.log('SP listening on ' + PORT))
