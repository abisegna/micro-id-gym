'use strict'
// Minimal SAML 2.0 SP on samlify (SP-initiated, Response over HTTP-POST). Release under test mounted as
// /app/node_modules. The IdP signs the whole Response (message / Response-level signature): wantMessageSigned true,
// wantAssertionsSigned false. /acs consumes the posted Response with parseLoginResponse; on success the extracted
// NameID is stored and /app returns it as JSON {username}. This is the surface of CVE-2025-47949: a signature
// wrapping response where the signature is valid but the extracted assertion is attacker-chosen on the affected
// release.
const express = require('express')
const session = require('express-session')
const saml = require('samlify')
if (typeof saml.setSchemaValidator === 'function') saml.setSchemaValidator({ validate: () => Promise.resolve('skipped') })

const PORT = Number(process.env.PORT)
const sp = saml.ServiceProvider({
  entityID: process.env.SP_ENTITY,
  authnRequestsSigned: false,
  wantMessageSigned: true,
  wantAssertionsSigned: false,
  wantLogoutResponseSigned: false,
  wantLogoutRequestSigned: false,
  isAssertionEncrypted: false,
  assertionConsumerService: [{ Binding: saml.Constants.namespace.binding.post, Location: process.env.ACS }]
})
const idp = saml.IdentityProvider({
  entityID: process.env.IDP_ISSUER,
  singleSignOnService: [{ Binding: saml.Constants.namespace.binding.redirect, Location: process.env.IDP_SSO }],
  signingCert: process.env.IDP_CERT_PEM,
  isAssertionEncrypted: false
})

const app = express()
app.use(express.urlencoded({ extended: false, limit: '5mb' }))
app.use(session({ secret: process.env.APP_SECRET || 'x', resave: false, saveUninitialized: true }))

app.get('/login', (req, res) => {
  const { context } = sp.createLoginRequest(idp, 'redirect')
  res.redirect(context + '&RelayState=' + encodeURIComponent('msc-rs-relay'))
})

app.post('/acs', async (req, res) => {
  try {
    const parsed = await sp.parseLoginResponse(idp, 'post', req)
    const ex = parsed.extract || {}
    const nameID = ex.nameID || (ex.subject && ex.subject.nameID) || ''
    req.session.username = String(nameID)
    return res.redirect('/app')
  } catch (e) {
    return res.status(401).json({ authenticated: 'False', reason: (e && e.message ? e.message : String(e)) })
  }
})

app.get('/app', (req, res) => {
  if (req.session && req.session.username) return res.json({ authenticated: 'True', username: req.session.username })
  return res.json({ authenticated: 'False' })
})

app.listen(PORT, '0.0.0.0', () => console.log('samlify SP on ' + PORT))
