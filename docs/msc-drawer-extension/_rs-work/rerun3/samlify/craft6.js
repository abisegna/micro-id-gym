'use strict'
// Signs the conforming SAMLResponse at the Response (message) level using xml-crypto 6.x (the version samlify 2.10.0
// bundles), so the conforming artifact is accepted by both releases. Reuses the same Response body as craft.js.
const fs = require('fs')
const { SignedXml } = require('/app/node_modules/samlify/node_modules/xml-crypto')
const priv = fs.readFileSync('/keys/idp.key')
const certPem = fs.readFileSync('/keys/idp.crt', 'utf8')
const certDerB64 = certPem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '')
const ISS = process.env.IDP_ISSUER, ACS = process.env.ACS_URL, SP = process.env.SP_ENTITY
const IR = '_fixedInResponseTo0000000000000000'
const now = new Date().toISOString().replace(/\.\d+Z$/, 'Z')
const later = new Date(Date.now() + 600000).toISOString().replace(/\.\d+Z$/, 'Z')
const RID = '_r' + Math.random().toString(16).slice(2), AID = '_a' + Math.random().toString(16).slice(2)
const xml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${RID}" Version="2.0" IssueInstant="${now}" Destination="${ACS}" InResponseTo="${IR}"><saml:Issuer>${ISS}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="${AID}" Version="2.0" IssueInstant="${now}"><saml:Issuer>${ISS}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">rs-tester</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="${later}" Recipient="${ACS}" InResponseTo="${IR}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="${now}" NotOnOrAfter="${later}"><saml:AudienceRestriction><saml:Audience>${SP}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="${now}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion></samlp:Response>`
const sig = new SignedXml({ privateKey: priv, signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256', canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#' })
sig.addReference({ xpath: "/*[local-name(.)='Response']", transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', 'http://www.w3.org/2001/10/xml-exc-c14n#'], digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256' })
sig.getKeyInfoContent = () => `<X509Data><X509Certificate>${certDerB64}</X509Certificate></X509Data>`
sig.computeSignature(xml, { location: { reference: "/*[local-name(.)='Response']", action: 'append' } })
fs.writeFileSync('/out/conforming.b64', Buffer.from(sig.getSignedXml()).toString('base64'))
console.log('conforming6 written (xml-crypto 6.x), NameID=rs-tester')
