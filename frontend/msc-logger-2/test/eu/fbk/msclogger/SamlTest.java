package eu.fbk.msclogger;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.zip.Deflater;

/** Self-contained tests of the SAML enrichment: java -cp ... eu.fbk.msclogger.SamlTest */
public final class SamlTest {
    private static int failures = 0;

    private static void check(boolean ok, String what) {
        System.out.println((ok ? "PASS " : "FAIL ") + what);
        if (!ok) failures++;
    }

    static String redirectEncode(String xml) {
        Deflater d = new Deflater(Deflater.DEFAULT_COMPRESSION, true);
        d.setInput(xml.getBytes(StandardCharsets.UTF_8));
        d.finish();
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        while (!d.finished()) b.write(buf, 0, d.deflate(buf));
        return Base64.getEncoder().encodeToString(b.toByteArray());
    }

    static String postEncode(String xml) {
        return Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8));
    }

    static final String AUTHN = "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
            + "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"id-req-1\" Version=\"2.0\" "
            + "Destination=\"http://localhost:8080/realms/r/protocol/saml\" "
            + "AssertionConsumerServiceURL=\"http://localhost:5060/acs\" "
            + "ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\">"
            + "<saml:Issuer>msc-sp</saml:Issuer></samlp:AuthnRequest>";

    static final String RESPONSE = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
            + "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" "
            + "ID=\"id-res-1\" InResponseTo=\"id-req-1\" Destination=\"http://localhost:5060/acs\" Version=\"2.0\">"
            + "<saml:Issuer>http://localhost:8080/realms/r</saml:Issuer><ds:Signature/>"
            + "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>"
            + "<saml:Assertion ID=\"a1\"><saml:Issuer>http://localhost:8080/realms/r</saml:Issuer>"
            + "<saml:Subject><saml:SubjectConfirmation><saml:SubjectConfirmationData InResponseTo=\"id-req-1\" "
            + "Recipient=\"http://localhost:5060/acs\"/></saml:SubjectConfirmation></saml:Subject>"
            + "<saml:Conditions><saml:AudienceRestriction><saml:Audience>msc-sp</saml:Audience></saml:AudienceRestriction>"
            + "</saml:Conditions></saml:Assertion></samlp:Response>";

    public static void main(String[] args) throws Exception {
        Map<String, String> f = Saml.fields(redirectEncode(AUTHN), true);
        check("AuthnRequest".equals(f.get("SAMLMessage")), "Redirect binding: AuthnRequest inflated and parsed");
        check("id-req-1".equals(f.get("ID")) && "msc-sp".equals(f.get("Issuer")), "AuthnRequest ID and Issuer");
        check("http://localhost:5060/acs".equals(f.get("AssertionConsumerServiceURL")), "AssertionConsumerServiceURL");

        f = Saml.fields(postEncode(RESPONSE), false);
        check("Response".equals(f.get("SAMLMessage")) && "id-req-1".equals(f.get("InResponseTo")), "POST binding: Response and InResponseTo");
        check("Success".equals(f.get("StatusCode")), "StatusCode shortened to its last segment");
        check("present".equals(f.get("ResponseSignature")) && !f.containsKey("AssertionSignature"), "signature presence: Response signed, Assertion not");
        check("msc-sp".equals(f.get("Audience")) && "http://localhost:5060/acs".equals(f.get("Recipient")), "Audience and Recipient of the Assertion");
        check("id-req-1".equals(f.get("SubjectInResponseTo")), "InResponseTo of the SubjectConfirmationData");

        f = Saml.fields(postEncode(AUTHN), true);
        check("AuthnRequest".equals(f.get("SAMLMessage")), "a message without DEFLATE in a query is still decoded");
        f = Saml.fields("not base64 !!", false);
        check("undecodable".equals(f.get("SAMLMessage")), "invalid Base64 is reported as undecodable");
        String xxe = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>"
                + "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"&x;\"/>";
        f = Saml.fields(postEncode(xxe), false);
        check("undecodable".equals(f.get("SAMLMessage")) && !f.containsKey("ID"), "a document with a DTD is rejected (no entity expansion)");
        f = Saml.fields(postEncode("<foo xmlns=\"urn:other\"/>"), false);
        check("undecodable".equals(f.get("SAMLMessage")), "XML outside the SAML protocol namespace is not taken as SAML");

        String html = "<HTML><BODY Onload=\"document.forms[0].submit()\"><FORM METHOD=\"POST\" ACTION=\"http://localhost:5060/acs\">"
                + "<INPUT TYPE=\"HIDDEN\" NAME=\"SAMLResponse\" VALUE=\"" + postEncode(RESPONSE).replace("+", "&#43;") + "\"/>"
                + "<INPUT TYPE=\"HIDDEN\" NAME=\"RelayState\" VALUE=\"rs-1\"/></FORM></BODY></HTML>";
        Map<String, String> form = Saml.formFields(html);
        check("rs-1".equals(form.get("RelayState")) && form.containsKey("SAMLResponse"), "hidden fields of an auto-submit form");
        check("id-req-1".equals(Saml.fields(form.get("SAMLResponse"), false).get("InResponseTo")), "HTML character references unescaped before decoding");
        check(Saml.formFields("<html><input name=\"q\" value=\"1\"></html>").isEmpty(), "forms without a SAML message are ignored");

        // end to end through the pipeline: the decoded fields become metadata of the event
        Config cfg = new Config();
        cfg.webapp = ""; cfg.eventLog = ""; cfg.keepAnomalous = true; cfg.defaultSource = "User-Agent";
        cfg.listeners.put("8081", "User-Agent");
        Config.Endpoint idp = new Config.Endpoint();
        idp.actor = "IdP"; idp.host = "localhost:8080"; idp.path = "/realms/r/protocol/saml";
        cfg.endpoints.add(idp);
        cfg.metadata.addAll(List.of("ID", "InResponseTo", "RelayState", "Audience"));
        Pipeline p = new Pipeline(cfg);
        List<Event> ev = p.process(new HttpExchange("8081", 1,
                ("GET /realms/r/protocol/saml?SAMLRequest=" + java.net.URLEncoder.encode(redirectEncode(AUTHN), "UTF-8")
                        + "&RelayState=rs-1 HTTP/1.1\r\nHost: localhost:8080\r\n\r\n").getBytes(StandardCharsets.ISO_8859_1),
                ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" + html).getBytes(StandardCharsets.ISO_8859_1), "localhost:8080"));
        check("id-req-1".equals(ev.get(0).metadata.get("ID")[0]) && "query SAMLRequest".equals(ev.get(0).metadata.get("ID")[1]), "pipeline: ID of the AuthnRequest in the metadata of the request");
        check("id-req-1".equals(ev.get(1).metadata.get("InResponseTo")[0]) && "rs-1".equals(ev.get(1).metadata.get("RelayState")[0]), "pipeline: InResponseTo and RelayState of the posted Response");
        check(ev.get(1).body.indexOf(postEncode(RESPONSE).replace("+", "&#43;")) < 0 && ev.get(1).payload.stream().noneMatch(x -> x[2].equals(postEncode(RESPONSE))),
                "pipeline: the SAMLResponse (it carries the assertion) is redacted in the payload and in the HTML body");

        if (args.length > 0) signatureTests(args[0]);
        System.out.println(failures == 0 ? "ALL SAML TESTS PASSED" : failures + " FAILURE(S)");
        if (failures > 0) System.exit(1);
    }

    static final String UNSIGNED = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
            + "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"id-res-1\" InResponseTo=\"id-req-1\" Version=\"2.0\">"
            + "<saml:Issuer>http://localhost:8080/realms/r</saml:Issuer>"
            + "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>"
            + "<saml:Assertion ID=\"a1\"><saml:Issuer>http://localhost:8080/realms/r</saml:Issuer>"
            + "<saml:Subject><saml:NameID>alice</saml:NameID></saml:Subject>"
            + "<saml:Conditions><saml:AudienceRestriction><saml:Audience>msc-sp</saml:Audience></saml:AudienceRestriction>"
            + "</saml:Conditions></saml:Assertion></samlp:Response>";

    /** Signs the Response with an enveloped signature of the root, Exclusive C14N, RSA-SHA256, certificate in KeyInfo. */
    static String sign(String xml, java.security.PrivateKey key, java.security.cert.X509Certificate cert) throws Exception {
        return sign(xml, key, cert, "ID", Saml.PROTOCOL_NS);
    }

    /** As sign, for a root identified by the attribute idAttr (ResponseID in SAML 1.x) in the protocol namespace ns. */
    static String sign(String xml, java.security.PrivateKey key, java.security.cert.X509Certificate cert, String idAttr, String ns) throws Exception {
        javax.xml.parsers.DocumentBuilderFactory f = javax.xml.parsers.DocumentBuilderFactory.newInstance();
        f.setNamespaceAware(true);
        org.w3c.dom.Document d = f.newDocumentBuilder().parse(new java.io.ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        org.w3c.dom.Element root = d.getDocumentElement();
        root.setIdAttribute(idAttr, true);
        javax.xml.crypto.dsig.XMLSignatureFactory x = javax.xml.crypto.dsig.XMLSignatureFactory.getInstance("DOM");
        javax.xml.crypto.dsig.Reference ref = x.newReference("#id-res-1", x.newDigestMethod(javax.xml.crypto.dsig.DigestMethod.SHA256, null),
                java.util.List.of(x.newTransform(javax.xml.crypto.dsig.Transform.ENVELOPED, (javax.xml.crypto.dsig.spec.TransformParameterSpec) null),
                        x.newTransform(javax.xml.crypto.dsig.CanonicalizationMethod.EXCLUSIVE, (javax.xml.crypto.dsig.spec.TransformParameterSpec) null)), null, null);
        javax.xml.crypto.dsig.SignedInfo si = x.newSignedInfo(
                x.newCanonicalizationMethod(javax.xml.crypto.dsig.CanonicalizationMethod.EXCLUSIVE, (javax.xml.crypto.dsig.spec.C14NMethodParameterSpec) null),
                x.newSignatureMethod("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", null), java.util.List.of(ref));
        javax.xml.crypto.dsig.keyinfo.KeyInfoFactory kif = x.getKeyInfoFactory();
        javax.xml.crypto.dsig.keyinfo.KeyInfo ki = kif.newKeyInfo(java.util.List.of(kif.newX509Data(java.util.List.of(cert))));
        org.w3c.dom.Node status = root.getElementsByTagNameNS(ns, "Status").item(0);
        javax.xml.crypto.dsig.dom.DOMSignContext ctx = new javax.xml.crypto.dsig.dom.DOMSignContext(key, root, status);
        x.newXMLSignature(si, ki).sign(ctx);
        java.io.StringWriter w = new java.io.StringWriter();
        javax.xml.transform.TransformerFactory.newInstance().newTransformer().transform(new javax.xml.transform.dom.DOMSource(d), new javax.xml.transform.stream.StreamResult(w));
        return w.toString();
    }

    /** Signs the Assertion (ID a1) with an enveloped signature, Exclusive C14N, RSA-SHA256, certificate in KeyInfo. */
    static String signAssertion(String xml, java.security.PrivateKey key, java.security.cert.X509Certificate cert) throws Exception {
        javax.xml.parsers.DocumentBuilderFactory f = javax.xml.parsers.DocumentBuilderFactory.newInstance();
        f.setNamespaceAware(true);
        org.w3c.dom.Document d = f.newDocumentBuilder().parse(new java.io.ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        org.w3c.dom.Element assertion = (org.w3c.dom.Element) d.getElementsByTagNameNS(Saml.ASSERTION_NS, "Assertion").item(0);
        assertion.setIdAttribute("ID", true);
        javax.xml.crypto.dsig.XMLSignatureFactory x = javax.xml.crypto.dsig.XMLSignatureFactory.getInstance("DOM");
        javax.xml.crypto.dsig.Reference ref = x.newReference("#a1", x.newDigestMethod(javax.xml.crypto.dsig.DigestMethod.SHA256, null),
                java.util.List.of(x.newTransform(javax.xml.crypto.dsig.Transform.ENVELOPED, (javax.xml.crypto.dsig.spec.TransformParameterSpec) null),
                        x.newTransform(javax.xml.crypto.dsig.CanonicalizationMethod.EXCLUSIVE, (javax.xml.crypto.dsig.spec.TransformParameterSpec) null)), null, null);
        javax.xml.crypto.dsig.SignedInfo si = x.newSignedInfo(
                x.newCanonicalizationMethod(javax.xml.crypto.dsig.CanonicalizationMethod.EXCLUSIVE, (javax.xml.crypto.dsig.spec.C14NMethodParameterSpec) null),
                x.newSignatureMethod("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", null), java.util.List.of(ref));
        javax.xml.crypto.dsig.keyinfo.KeyInfoFactory kif = x.getKeyInfoFactory();
        javax.xml.crypto.dsig.keyinfo.KeyInfo ki = kif.newKeyInfo(java.util.List.of(kif.newX509Data(java.util.List.of(cert))));
        javax.xml.crypto.dsig.dom.DOMSignContext ctx = new javax.xml.crypto.dsig.dom.DOMSignContext(key, assertion, assertion.getFirstChild());
        x.newXMLSignature(si, ki).sign(ctx);
        java.io.StringWriter w = new java.io.StringWriter();
        javax.xml.transform.TransformerFactory.newInstance().newTransformer().transform(new javax.xml.transform.dom.DOMSource(d), new javax.xml.transform.stream.StreamResult(w));
        return w.toString();
    }

    /** Wraps the Assertion as an EncryptedAssertion: a one-time AES-128 key wrapped with RSA-OAEP-MGF1(SHA-1) for the SP, the Assertion under AES-128-CBC. */
    static String encryptAssertion(String assertionXml, java.security.PublicKey sp) throws Exception {
        byte[] plain = assertionXml.getBytes(StandardCharsets.UTF_8);
        int pad = 16 - (plain.length % 16);   // XML Encryption padding: 1..16 octets, the last one the count
        byte[] padded = java.util.Arrays.copyOf(plain, plain.length + pad);
        padded[padded.length - 1] = (byte) pad;
        javax.crypto.KeyGenerator kg = javax.crypto.KeyGenerator.getInstance("AES");
        kg.init(128);
        javax.crypto.SecretKey cek = kg.generateKey();
        byte[] iv = new byte[16];
        java.security.SecureRandom.getInstanceStrong().nextBytes(iv);
        javax.crypto.Cipher data = javax.crypto.Cipher.getInstance("AES/CBC/NoPadding");
        data.init(javax.crypto.Cipher.ENCRYPT_MODE, cek, new javax.crypto.spec.IvParameterSpec(iv));
        byte[] body = data.doFinal(padded);
        byte[] ct = java.util.Arrays.copyOf(iv, iv.length + body.length);
        System.arraycopy(body, 0, ct, iv.length, body.length);
        javax.crypto.Cipher wrap = javax.crypto.Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding");
        wrap.init(javax.crypto.Cipher.ENCRYPT_MODE, sp);
        String wrapped = Base64.getEncoder().encodeToString(wrap.doFinal(cek.getEncoded()));
        String cipher = Base64.getEncoder().encodeToString(ct);
        return "<saml:EncryptedAssertion xmlns:saml=\"" + Saml.ASSERTION_NS + "\">"
                + "<xenc:EncryptedData xmlns:xenc=\"" + Saml.XENC_NS + "\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\">"
                + "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#aes128-cbc\"/>"
                + "<ds:KeyInfo xmlns:ds=\"" + Saml.DSIG_NS + "\"><xenc:EncryptedKey>"
                + "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"/>"
                + "<xenc:CipherData><xenc:CipherValue>" + wrapped + "</xenc:CipherValue></xenc:CipherData>"
                + "</xenc:EncryptedKey></ds:KeyInfo>"
                + "<xenc:CipherData><xenc:CipherValue>" + cipher + "</xenc:CipherValue></xenc:CipherData>"
                + "</xenc:EncryptedData></saml:EncryptedAssertion>";
    }

    static void signatureTests(String keystore) throws Exception {
        java.security.KeyStore ks = java.security.KeyStore.getInstance("PKCS12");
        ks.load(new java.io.FileInputStream(keystore), "changeit".toCharArray());
        java.security.PrivateKey key = (java.security.PrivateKey) ks.getKey("idp", "changeit".toCharArray());
        java.security.cert.X509Certificate cert = (java.security.cert.X509Certificate) ks.getCertificate("idp");
        String signed = sign(UNSIGNED, key, cert);
        Map<String, String> f = Saml.fields(postEncode(signed), false);
        check("valid".equals(f.get("ResponseSignatureStatus")) && "root".equals(f.get("ResponseSignatureCovers"))
                && Saml.fingerprint(cert).equals(f.get("ResponseSignatureSigner")) && "1".equals(f.get("AssertionCount"))
                && "0".equals(f.get("IdentityOutsideSignature")),
                "signature: a signed Response is valid, covers the root, signer fingerprint recorded, nothing outside");
        f = Saml.fields(postEncode(signed.replace(">msc-sp<", ">other-sp<")), false);
        check("invalid".equals(f.get("ResponseSignatureStatus")), "signature: a Response changed after signing is invalid");
        String wrapped = signed.replace("<saml:Assertion ID=\"a1\">", "<saml:Assertion ID=\"evil\"><saml:Issuer>http://localhost:8080/realms/r</saml:Issuer>"
                + "<saml:Subject><saml:NameID>admin</saml:NameID></saml:Subject></saml:Assertion><saml:Assertion ID=\"a1\">");
        f = Saml.fields(postEncode(wrapped), false);
        check("2".equals(f.get("AssertionCount")), "signature: a wrapped Response holds two assertions");
        String sa = signAssertion(UNSIGNED, key, cert);
        f = Saml.fields(postEncode(sa), false);
        check("valid".equals(f.get("AssertionSignatureStatus")) && "assertion".equals(f.get("AssertionSignatureCovers"))
                && "0".equals(f.get("IdentityOutsideSignature")),
                "signature: a signed Assertion covers itself, no identity outside it");
        String wrap1 = sa.replaceFirst("</saml:Issuer>",
                "</saml:Issuer><saml:Subject><saml:NameID>admin</saml:NameID></saml:Subject>");
        f = Saml.fields(postEncode(wrap1), false);
        check("valid".equals(f.get("AssertionSignatureStatus")) && "1".equals(f.get("AssertionCount"))
                && !"0".equals(f.get("IdentityOutsideSignature")),
                "signature wrapping: identity outside the signed Assertion is counted (one Assertion, signature still valid)");
        f = Saml.fields(postEncode(UNSIGNED), false);
        check("done".equals(f.get("SignatureAnalysis")) && !f.containsKey("ResponseSignatureStatus") && !f.containsKey("AssertionSignatureStatus"),
                "signature: an unsigned Response has no signature status");
        // signature wrapping with a moved Response signature (samlify): outer Response, forged Assertion, the genuine
        // signature as a child of the outer Response, the genuine Response nested whole without its Signature element
        int s0 = signed.indexOf("<ds:Signature"), s1 = signed.indexOf("</ds:Signature>") + "</ds:Signature>".length();
        if (s0 < 0) { s0 = signed.indexOf("<Signature"); s1 = signed.indexOf("</Signature>") + "</Signature>".length(); }
        String sigXml = signed.substring(s0, s1), inner = signed.substring(signed.indexOf("<samlp:Response"), s0) + signed.substring(s1);
        String moved = "<samlp:Response xmlns:samlp=\"" + Saml.PROTOCOL_NS + "\" xmlns:saml=\"" + Saml.ASSERTION_NS + "\" ID=\"outer\" Version=\"2.0\">"
                + "<saml:Issuer>http://localhost:8080/realms/r</saml:Issuer>"
                + "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>"
                + "<saml:Assertion ID=\"evil\"><saml:Issuer>http://localhost:8080/realms/r</saml:Issuer>"
                + "<saml:Subject><saml:NameID>admin</saml:NameID></saml:Subject></saml:Assertion>" + sigXml + inner + "</samlp:Response>";
        f = Saml.fields(postEncode(moved), false);
        check("valid".equals(f.get("ResponseSignatureStatus")) && "other".equals(f.get("ResponseSignatureCovers"))
                && "2".equals(f.get("AssertionCount")) && "alice".equals(f.get("SignedSubjectNameID")),
                "moved Response signature: SignedSubjectNameID is the principal inside the element the signature covers (got "
                        + f.get("ResponseSignatureStatus") + "/" + f.get("ResponseSignatureCovers") + "/" + f.get("SignedSubjectNameID") + ")");
        // signature wrapping: a forged Assertion placed first, the genuinely signed Assertion second. The signed
        // Subject is read from the Assertion the signature covers (alice), not from the first (admin): CXF/samlify.
        String forged = "<saml:Assertion ID=\"evil\"><saml:Issuer>http://localhost:8080/realms/r</saml:Issuer>"
                + "<saml:Subject><saml:NameID>admin</saml:NameID></saml:Subject></saml:Assertion>";
        String wrappedFirst = sa.replace("<saml:Assertion ID=\"a1\">", forged + "<saml:Assertion ID=\"a1\">");
        check(!wrappedFirst.equals(sa), "signature wrapping: the signed Assertion was found to inject a forged one before it");
        f = Saml.fields(postEncode(wrappedFirst), false);
        check("valid".equals(f.get("AssertionSignatureStatus")) && "assertion".equals(f.get("AssertionSignatureCovers"))
                && "2".equals(f.get("AssertionCount")) && !"0".equals(f.get("IdentityOutsideSignature"))
                && "alice".equals(f.get("SignedSubjectNameID")),
                "signature wrapping: SignedSubjectNameID is the principal of the signed Assertion, not of the forged first Assertion");

        // ---- SAML 1.x reader (Browser/POST profile): ResponseID / AssertionID, signature of the Response ----
        String a1 = "<saml:Assertion xmlns:saml=\"" + Saml.SAML1_NS + "\" MajorVersion=\"1\" MinorVersion=\"1\" AssertionID=\"as1\" Issuer=\"idp1\" IssueInstant=\"2026-06-01T10:00:00Z\">"
                + "<saml:Conditions NotBefore=\"2026-06-01T10:00:00Z\" NotOnOrAfter=\"2026-06-01T10:05:00Z\"><saml:AudienceRestrictionCondition><saml:Audience>sp1</saml:Audience></saml:AudienceRestrictionCondition></saml:Conditions>"
                + "<saml:AuthenticationStatement AuthenticationMethod=\"urn:oasis:names:tc:SAML:1.0:am:password\" AuthenticationInstant=\"2026-06-01T10:00:00Z\">"
                + "<saml:Subject><saml:NameIdentifier>alice</saml:NameIdentifier></saml:Subject></saml:AuthenticationStatement></saml:Assertion>";
        String r11 = "<samlp:Response xmlns:samlp=\"" + Saml.SAML1P_NS + "\" MajorVersion=\"1\" MinorVersion=\"1\" ResponseID=\"id-res-1\" Recipient=\"http://sp/acs\" IssueInstant=\"2026-06-01T10:00:00Z\">"
                + "<samlp:Status><samlp:StatusCode Value=\"samlp:Success\"/></samlp:Status>" + a1 + "</samlp:Response>";
        f = Saml.fields(postEncode(r11), false);
        check("Response".equals(f.get("SAMLMessage")) && "1.x".equals(f.get("SAMLVersion")) && "id-res-1".equals(f.get("ID"))
                && "http://sp/acs".equals(f.get("Recipient")) && "Success".equals(f.get("StatusCode")) && "idp1".equals(f.get("Issuer"))
                && "sp1".equals(f.get("Audience")) && "1".equals(f.get("AssertionCount")) && !f.containsKey("ResponseSignatureStatus")
                && !f.containsKey("SignedSubjectNameID"),
                "SAML 1.1 unsigned Response: fields read, no signature status, no signed Subject");
        String s11 = sign(r11, key, cert, "ResponseID", Saml.SAML1P_NS);
        f = Saml.validity(Saml.fields(postEncode(s11), false), java.time.Instant.parse("2026-06-01T10:01:00Z").toEpochMilli());
        check("valid".equals(f.get("ResponseSignatureStatus")) && "root".equals(f.get("ResponseSignatureCovers"))
                && Saml.fingerprint(cert).equals(f.get("ResponseSignatureSigner")) && "alice".equals(f.get("SignedSubjectNameID"))
                && "0".equals(f.get("IdentityOutsideSignature")) && "valid".equals(f.get("AssertionTime")),
                "SAML 1.1 signed Response: valid, covers the root, signer recorded, signed Subject alice, within its validity");
        f = Saml.fields(postEncode(s11.replace(">alice<", ">admin<")), false);
        check("invalid".equals(f.get("ResponseSignatureStatus")) && !f.containsKey("SignedSubjectNameID"),
                "SAML 1.1 Response changed after signing: invalid, no signed Subject");
        String two = r11.replace("<saml:Assertion ", "<saml:Assertion xmlns:saml=\"" + Saml.SAML1_NS + "\" AssertionID=\"evil\" Issuer=\"idp1\"><saml:AuthenticationStatement>"
                + "<saml:Subject><saml:NameIdentifier>admin</saml:NameIdentifier></saml:Subject></saml:AuthenticationStatement></saml:Assertion><saml:Assertion ");
        f = Saml.fields(postEncode(two), false);
        check("2".equals(f.get("AssertionCount")) && !f.containsKey("ResponseSignatureStatus") && !f.containsKey("SignedSubjectNameID"),
                "SAML 1.1 unsigned Response with two Assertions: counted, nothing signed");

        // ---- EncryptedAssertion reader (XML Encryption): the Assertion is decrypted with the SP private key ----
        java.security.PublicKey sp = cert.getPublicKey();
        String assertion = "<saml:Assertion xmlns:saml=\"" + Saml.ASSERTION_NS + "\" ID=\"a1\">"
                + "<saml:Issuer>http://localhost:8080/realms/r</saml:Issuer>"
                + "<saml:Subject><saml:NameID>alice</saml:NameID>"
                + "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">"
                + "<saml:SubjectConfirmationData Recipient=\"http://localhost:5060/acs\" InResponseTo=\"id-req-1\"/>"
                + "</saml:SubjectConfirmation></saml:Subject>"
                + "<saml:Conditions><saml:AudienceRestriction><saml:Audience>msc-sp</saml:Audience></saml:AudienceRestriction>"
                + "</saml:Conditions></saml:Assertion>";
        String encResponse = "<samlp:Response xmlns:samlp=\"" + Saml.PROTOCOL_NS + "\" xmlns:saml=\"" + Saml.ASSERTION_NS + "\" "
                + "ID=\"id-res-1\" InResponseTo=\"id-req-1\" Version=\"2.0\">"
                + "<saml:Issuer>http://localhost:8080/realms/r</saml:Issuer>"
                + "<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>"
                + encryptAssertion(assertion, sp) + "</samlp:Response>";
        f = Saml.fields(postEncode(encResponse), false);
        check("encrypted".equals(f.get("Assertion")) && !f.containsKey("Audience"),
                "EncryptedAssertion without a key: recorded as encrypted, no Assertion fields");
        f = Saml.fields(postEncode(encResponse), false, null, List.of(key));
        check("present".equals(f.get("Assertion")) && "msc-sp".equals(f.get("Audience"))
                && "http://localhost:5060/acs".equals(f.get("Recipient")) && "id-req-1".equals(f.get("SubjectInResponseTo")),
                "EncryptedAssertion with the SP key: decrypted, Audience and Recipient read from the Assertion");
        java.security.KeyPair other = java.security.KeyPairGenerator.getInstance("RSA").genKeyPair();
        f = Saml.fields(postEncode(encResponse), false, null, List.of(other.getPrivate()));
        check("encrypted".equals(f.get("Assertion")), "EncryptedAssertion with a key that does not match: left encrypted");

        // ---- subject confirmation and validity of the Assertion (SAML Profiles 4.1.4.2-4.1.4.3; SAML Core 2.5.1.2) ----
        long at = java.time.Instant.parse("2026-06-01T10:00:00Z").toEpochMilli();
        f = Saml.validity(Saml.fields(postEncode(timed("urn:oasis:names:tc:SAML:2.0:cm:bearer", "2026-06-01T10:05:00Z", "2026-06-01T10:05:00.000Z")), false), at);
        check("bearer".equals(f.get("SubjectConfirmationMethod")) && "valid".equals(f.get("AssertionTime")), "bearer Assertion within its NotOnOrAfter: bearer, valid");
        f = Saml.validity(Saml.fields(postEncode(timed("urn:oasis:names:tc:SAML:2.0:cm:bearer", "2026-06-01T09:59:59Z", "2026-06-01T10:05:00Z")), false), at);
        check("expired".equals(f.get("AssertionTime")), "NotOnOrAfter of the bearer SubjectConfirmationData passed: expired");
        f = Saml.validity(Saml.fields(postEncode(timed("urn:oasis:names:tc:SAML:2.0:cm:bearer", "2026-06-01T10:05:00Z", "2026-06-01T10:00:00Z")), false), at);
        check("expired".equals(f.get("AssertionTime")), "NotOnOrAfter of Conditions equal to the time of capture: expired (not on or after)");
        f = Saml.validity(Saml.fields(postEncode(timed("urn:oasis:names:tc:SAML:2.0:cm:holder-of-key", "2026-06-01T10:05:00Z", "2026-06-01T10:05:00Z")), false), at);
        check("holder-of-key".equals(f.get("SubjectConfirmationMethod")) && "valid".equals(f.get("AssertionTime")), "holder-of-key Assertion: method recorded, not bearer");
        f = Saml.validity(Saml.fields(postEncode(UNSIGNED), false), at);
        check("none".equals(f.get("SubjectConfirmationMethod")) && !f.containsKey("AssertionTime"), "no SubjectConfirmation and no NotOnOrAfter: none, no AssertionTime");
        f = Saml.validity(Saml.fields(postEncode(timed("urn:oasis:names:tc:SAML:2.0:cm:bearer", "2026-06-01T09:00:00Z", "2026-06-01T09:00:00Z")), false), 0);
        check(!f.containsKey("AssertionTime"), "time of capture unknown: no AssertionTime");
        f = Saml.validity(Saml.fields(postEncode(timed("urn:oasis:names:tc:SAML:2.0:cm:bearer", "yesterday", "soon")), false), at);
        check(!f.containsKey("AssertionTime"), "unreadable NotOnOrAfter: no AssertionTime");
        f = Saml.validity(Saml.fields(redirectEncode(AUTHN), true), at);
        check(!f.containsKey("AssertionTime") && !f.containsKey("SubjectConfirmationMethod"), "an AuthnRequest has neither field");
    }

    /** A Response whose Assertion has one SubjectConfirmation with the Method and NotOnOrAfter given, and Conditions with theirs. */
    static String timed(String method, String subjectLimit, String conditionsLimit) {
        return UNSIGNED.replace("<saml:NameID>alice</saml:NameID>", "<saml:NameID>alice</saml:NameID><saml:SubjectConfirmation Method=\"" + method
                + "\"><saml:SubjectConfirmationData NotOnOrAfter=\"" + subjectLimit + "\" Recipient=\"http://localhost:5060/acs\"/></saml:SubjectConfirmation>")
                .replace("<saml:Conditions>", "<saml:Conditions NotOnOrAfter=\"" + conditionsLimit + "\">");
    }
}
