'use strict'
// Minimal WS-Federation 1.2 passive-requestor IdP for the Fediz login-CSRF case (CVE-2017-7661 / CVE-2017-12631).
// GET /wsfed?wa=wsignin1.0&wtrealm=<realm>&wreply=<url>&wctx=<ctx> issues a signed SAML 2.0 assertion for the
// requested user, wrapped in a RequestSecurityTokenResponse (WS-Trust 1.2), and returns the auto-POST form that
// posts wa/wresult/wctx to wreply. The assertion carries the Fediz role claim so the RP can establish the context.
// Signing key/cert are mounted (generated at run time outside the container; never stored in the repo).
const express = require('express')
const fs = require('fs')
const Saml20 = require('saml').Saml20
const wsfedTemplates = require('wsfed/lib/templates')

const ISSUER = process.env.ISSUER
const PORT = Number(process.env.PORT || 11210)
const KEY = fs.readFileSync(process.env.KEY_PEM)
const CERT_PEM = fs.readFileSync(process.env.CERT_PEM, 'utf8')
const ROLE_CLAIM = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/role'

const app = express()
app.get('/idp-cert', (req, res) => res.type('text/plain').send(CERT_PEM))
app.get('/wsfed', (req, res, next) => {
  const q = req.query
  if (q.wa !== 'wsignin1.0') return res.status(400).send('unsupported wa')
  const wtrealm = q.wtrealm, wreply = q.wreply, wctx = q.wctx || ''
  const user = q.user || process.env.TEST_USER || 'alice'
  if (!wtrealm || !wreply) return res.status(400).send('wtrealm and wreply are required')
  const attributes = {}
  attributes[ROLE_CLAIM] = 'User'
  Saml20.create({
    cert: CERT_PEM, key: KEY, issuer: ISSUER, lifetimeInSeconds: 3600,
    audiences: wtrealm, recipient: wreply,
    nameIdentifier: user, nameIdentifierFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified',
    attributes: attributes
  }, (err, assertion) => {
    if (err) return next(err)
    const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
    const wresult = '<t:RequestSecurityTokenResponse Context="' + esc(wctx) +
      '" xmlns:t="http://schemas.xmlsoap.org/ws/2005/02/trust"><t:RequestedSecurityToken>' +
      assertion + '</t:RequestedSecurityToken></t:RequestSecurityTokenResponse>'
    res.set('Content-Type', 'text/html')
    res.send(wsfedTemplates.form({ callback: wreply, wctx: wctx, wresult: wresult }))
  })
})
app.listen(PORT, '0.0.0.0', () => console.log('Fediz WS-Fed IdP on ' + PORT + ' issuer ' + ISSUER))
