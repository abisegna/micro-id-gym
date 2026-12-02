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

        System.out.println(failures == 0 ? "ALL SAML TESTS PASSED" : failures + " FAILURE(S)");
        if (failures > 0) System.exit(1);
    }
}
