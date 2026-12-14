'use strict'
// Minimal WS-Federation 1.2 passive-requestor IdP for the Fediz spring2 cases (reused from the w8 harness;
// CVE-2016-4464 audience, CVE-2017-7661 login CSRF). GET /wsfed?wa=wsignin1.0&wtrealm&wreply&wctx[&user][&aud]
// issues a signed SAML 2.0 assertion (throwaway key) with the Fediz role claim, wrapped in a WS-Trust 1.2
// RequestSecurityTokenResponse, and returns the auto-POST form that posts wa/wresult/wctx to wreply.
//   &user : subject (default alice; the login-CSRF attacker uses bob).
//   &aud  : AudienceRestriction override (default = wtrealm). The audience attack (CVE-2016-4464) sets a
//           foreign audience; a fediz-core that does not match audienceUris still serves the app.
const express = require('express')
const fs = require('fs')
const Saml20 = require('saml').Saml20
const wsfedTemplates = require('wsfed/lib/templates')

const ISSUER = process.env.ISSUER
const PORT = Number(process.env.PORT || 13903)
const KEY = fs.readFileSync(process.env.KEY_PEM)
const CERT_PEM = fs.readFileSync(process.env.CERT_PEM, 'utf8')
const ROLE_CLAIM = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/role'

const app = express()
app.get('/idp-cert', (req, res) => res.type('text/plain').send(CERT_PEM))
app.get('/wsfed', (req, res, next) => {
  const q = req.query
  if (q.wa !== 'wsignin1.0') return res.status(400).send('unsupported wa')
  const wtrealm = q.wtrealm; const wreply = q.wreply; const wctx = q.wctx || ''
  const user = q.user || process.env.TEST_USER || 'alice'
  const audience = q.aud || wtrealm
  if (!wtrealm || !wreply) return res.status(400).send('wtrealm and wreply are required')
  const attributes = {}
  attributes[ROLE_CLAIM] = 'User'
  Saml20.create({
    cert: CERT_PEM, key: KEY, issuer: ISSUER, lifetimeInSeconds: 3600,
    audiences: audience, recipient: wreply,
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
