'use strict'
// Minimal WS-Federation 1.2 passive-requestor IdP (copy of the A13 companion, docs/.../_a13-work/idp/idp.js, unchanged
// logic; only the port/issuer defaults are set by the environment). GET /wsfed?wa=wsignin1.0&wtrealm&wctx&wreply
// issues a signed SAML 2.0 assertion for the fixed test user, wrapped in a RequestSecurityTokenResponse, and returns
// the auto-POST form that posts wa/wresult/wctx to wreply. Throwaway RSA key and certificate generated at start-up.
const express = require('express')
const { execSync } = require('child_process')
const fs = require('fs'), os = require('os'), path = require('path')
const Saml20 = require('saml').Saml20
const wsfedTemplates = require('wsfed/lib/templates')   // the node-wsfed auto-POST "form" template

const ISSUER = process.env.ISSUER || 'http://localhost:10042/wsfed'
const USER = process.env.TEST_USER || 'honest-user'
const PORT = Number(process.env.PORT || 10042)

const kd = fs.mkdtempSync(path.join(os.tmpdir(), 'wsfedidp'))
execSync(`openssl req -x509 -newkey rsa:2048 -keyout ${kd}/key.pem -out ${kd}/cert.pem -days 2 -nodes -subj /CN=wsfed-idp 2>/dev/null`)
const KEY = fs.readFileSync(`${kd}/key.pem`)
const CERT_PEM = fs.readFileSync(`${kd}/cert.pem`, 'utf8')

const app = express()
app.get('/idp-cert', (req, res) => res.type('text/plain').send(CERT_PEM))
app.get('/wsfed', (req, res, next) => {
  const q = req.query
  if (q.wa !== 'wsignin1.0') return res.status(400).send('unsupported wa')
  const wtrealm = q.wtrealm, wreply = q.wreply, wctx = q.wctx || ''
  if (!wtrealm || !wreply) return res.status(400).send('wtrealm and wreply are required')
  Saml20.create({
    cert: CERT_PEM, key: KEY, issuer: ISSUER, lifetimeInSeconds: 3600,
    audiences: wtrealm, recipient: wreply,
    nameIdentifier: USER, nameIdentifierFormat: 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
    attributes: { 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress': USER }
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
app.listen(PORT, '0.0.0.0', () => console.log('IdP listening on ' + PORT + ' issuer ' + ISSUER))
