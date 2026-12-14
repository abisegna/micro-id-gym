'use strict'
// Minimal local SAML 2.0 IdP (reconstructed: throwaway signer). On GET /sso it mints a freshly signed
// SAMLResponse (Response-level enveloped exc-c14n rsa-sha256 signature, throwaway key) for the configured
// SUBJECT and returns an HTTP-POST auto-submit form to the SP's ACS. No user interaction: the driver applies
// the attack transform (if any) to the returned SAMLResponse before posting it to the ACS.
const http = require('http')
const fs = require('fs')
const zlib = require('zlib')
const { SignedXml } = require('xml-crypto')

function requestId (b64) {
  // HTTP-Redirect binding: SAMLRequest = base64(DEFLATE(xml)). Echo its ID as InResponseTo.
  try {
    const xml = zlib.inflateRawSync(Buffer.from(b64, 'base64')).toString('utf8')
    const m = xml.match(/\bID="([^"]+)"/)
    return m ? m[1] : '_req0'
  } catch (e) { return '_req0' }
}
const PORT = Number(process.env.IDP_PORT || 13901)
const KEY = fs.readFileSync(process.env.IDP_KEY)
const CERT = fs.readFileSync(process.env.IDP_CERT)
const ACS = process.env.ACS
const AUD = process.env.AUD                 // the SP issuer / audience
const ISS = process.env.IDP_ISSUER          // the IdP entityID (Response Issuer)
const SUBJECT = process.env.SUBJECT || 'fakeadmin'
const iso = t => new Date(t).toISOString().replace(/\.\d+Z$/, 'Z')

function sign (irt) {
  const now = Date.now()
  const RESP = '_r' + Math.random().toString(16).slice(2, 10)
  const ASSN = '_a' + Math.random().toString(16).slice(2, 10)
  const nb = iso(now - 300000); const na = iso(now + 3600000)
  const resp = '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="' + RESP + '" Version="2.0" IssueInstant="' + iso(now) + '" Destination="' + ACS + '" InResponseTo="' + irt + '"><saml:Issuer>' + ISS + '</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="' + ASSN + '" Version="2.0" IssueInstant="' + iso(now) + '"><saml:Issuer>' + ISS + '</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">' + SUBJECT + '</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="' + irt + '" NotOnOrAfter="' + na + '" Recipient="' + ACS + '"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="' + nb + '" NotOnOrAfter="' + na + '"><saml:AudienceRestriction><saml:Audience>' + AUD + '</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="' + iso(now) + '" SessionIndex="' + ASSN + '"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion></samlp:Response>'
  const sig = new SignedXml({ privateKey: KEY, publicCert: CERT, signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#' })
  sig.addReference({ xpath: "//*[local-name(.)='Response']", digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256', transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', 'http://www.w3.org/2001/10/xml-exc-c14n#'] })
  sig.computeSignature(resp, { location: { reference: "//*[local-name(.)='Status']", action: 'after' } })
  return sig.getSignedXml()
}

http.createServer((req, res) => {
  const u = new URL(req.url, 'http://localhost')
  if (!u.pathname.startsWith('/sso')) { res.writeHead(404); return res.end('no') }
  const relay = u.searchParams.get('RelayState') || ''
  const irt = requestId(u.searchParams.get('SAMLRequest') || '')
  const b64 = Buffer.from(sign(irt), 'utf8').toString('base64')
  const form = '<!doctype html><html><body><form id="f" method="post" action="' + ACS + '">' +
    '<input type="hidden" name="SAMLResponse" value="' + b64 + '"/>' +
    '<input type="hidden" name="RelayState" value="' + relay + '"/></form>' +
    '<script>document.getElementById("f").submit()</script></body></html>'
  res.writeHead(200, { 'content-type': 'text/html' }); res.end(form)
}).listen(PORT, '0.0.0.0', () => console.log('IdP listening on ' + PORT))
