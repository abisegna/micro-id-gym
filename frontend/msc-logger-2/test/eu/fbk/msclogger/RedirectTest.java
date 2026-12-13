package eu.fbk.msclogger;

import eu.fbk.msclogger.conformance.Checker;

import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Tests of the HTTP-Redirect binding of a SAML Response (SAML Bindings, Section 3.4.4.1): the detached signature over
 * the query string, verified by the Logger and evaluated by requirement S22 of the Checker.
 * Usage: java -cp ... eu.fbk.msclogger.RedirectTest build/test-idp.p12   (run from the module directory)
 */
public final class RedirectTest {
    private static int failures = 0;
    static final String KC = "http://localhost:8080/realms/r";
    static final String RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

    private static void check(boolean ok, String what) {
        System.out.println((ok ? "PASS " : "FAIL ") + what);
        if (!ok) failures++;
    }

    /**
     * Query string of a Redirect Response, as a browser sends it: SAMLResponse, RelayState, SigAlg, and Signature, the
     * detached signature over SAMLResponse=...&RelayState=...&SigAlg=... (each value percent-encoded).
     */
    static String query(String xml, String relay, PrivateKey key, String sigAlg) throws Exception {
        String saml = URLEncoder.encode(SamlTest.redirectEncode(xml), "UTF-8");
        String alg = URLEncoder.encode(sigAlg, "UTF-8");
        String signed = "SAMLResponse=" + saml + "&RelayState=" + relay + "&SigAlg=" + alg;
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(key);
        s.update(signed.getBytes(StandardCharsets.UTF_8));
        return signed + "&Signature=" + URLEncoder.encode(Base64.getEncoder().encodeToString(s.sign()), "UTF-8");
    }

    /** Runs the Logger on one request to the ACS: a GET with the query, or a POST with the form body. */
    static List<Map<String, Object>> capture(String target, String form, List<X509Certificate> trusted) throws Exception {
        Config cfg = new Config();
        cfg.webapp = ""; cfg.eventLog = ""; cfg.keepAnomalous = true; cfg.defaultSource = "User-Agent";
        Config.Endpoint sp = new Config.Endpoint();
        sp.actor = "SP"; sp.host = "localhost:5060"; sp.path = "/acs";
        cfg.endpoints.add(sp);
        Config.LabelRule acs = new Config.LabelRule();
        acs.label = "ACS"; acs.generic = "Request"; acs.path = "/acs"; acs.requiredParams.add("SAMLResponse");
        cfg.labels.add(acs);
        cfg.metadata.addAll(List.of("SAMLResponse", "ID", "InResponseTo", "RelayState", "Issuer", "Audience", "Destination"));
        cfg.samlSignerCertificates = trusted;
        String request = form == null
                ? "GET /acs?" + target + " HTTP/1.1\r\nHost: localhost:5060\r\n\r\n"
                : "POST /acs HTTP/1.1\r\nHost: localhost:5060\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: "
                        + form.length() + "\r\n\r\n" + form;
        List<Event> ev = new Pipeline(cfg).process(new HttpExchange("8081", 1,
                request.getBytes(StandardCharsets.ISO_8859_1), new byte[0], "localhost:5060"));
        List<Map<String, Object>> run = new ArrayList<>();
        for (Event e : ev) run.add(e.toMap());
        return run;
    }

    /** The outcome of S22 in a run, for a model whose trusted signer for the Issuer is the fingerprint given. */
    @SuppressWarnings("unchecked")
    static String s22(List<Map<String, Object>> run, String trustedFingerprint) throws Exception {
        Map<String, Object> model = new LinkedHashMap<>((Map<String, Object>) Json.parse(new String(
                java.nio.file.Files.readAllBytes(java.nio.file.Paths.get("config/reference-saml-sso.json")), StandardCharsets.UTF_8)));
        Map<String, Object> trust = new LinkedHashMap<>();
        trust.put(KC, List.of(trustedFingerprint));
        model.put("trustedSigners", trust);
        Checker c = new Checker(model);
        c.check(run);
        for (Map<String, Object> e : c.evaluations)
            if ("S22".equals(e.get("id"))) return e.get("status") + ": " + e.get("detail");
        return "absent";
    }

    /** The status of a requirement of the shipped SAML model in a run (see {@link #s22}). */
    @SuppressWarnings("unchecked")
    static String status(List<Map<String, Object>> run, String trustedFingerprint, String id) throws Exception {
        Map<String, Object> model = new LinkedHashMap<>((Map<String, Object>) Json.parse(new String(
                java.nio.file.Files.readAllBytes(java.nio.file.Paths.get("config/reference-saml-sso.json")), StandardCharsets.UTF_8)));
        Map<String, Object> trust = new LinkedHashMap<>();
        trust.put(KC, List.of(trustedFingerprint));
        model.put("trustedSigners", trust);
        Checker c = new Checker(model);
        c.check(run);
        for (Map<String, Object> e : c.evaluations)
            if (id.equals(e.get("id"))) return String.valueOf(e.get("status"));
        return "absent";
    }

    /** The recorded value of a metadata field of the ACS request, or null. */
    @SuppressWarnings("unchecked")
    static String meta(List<Map<String, Object>> run, String field) {
        Object x = ((Map<String, Object>) run.get(0).get("metadata")).get(field);
        return x instanceof Map ? String.valueOf(((Map<String, Object>) x).get("value")) : null;
    }

    static String response() {
        return SamlTest.UNSIGNED.replace("http://localhost:8080/realms/r", KC).replace("ID=\"id-res-1\"",
                "ID=\"id-res-1\" Destination=\"http://localhost:5060/acs\"");
    }

    public static void main(String[] args) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(new java.io.FileInputStream(args[0]), "changeit".toCharArray());
        PrivateKey key = (PrivateKey) ks.getKey("idp", "changeit".toCharArray());
        X509Certificate cert = (X509Certificate) ks.getCertificate("idp");
        String fp = Saml.fingerprint(cert);
        List<X509Certificate> trusted = List.of(cert);
        String xml = response();

        // 1. a valid detached signature passes S22; the raw signature and SAMLResponse are not recorded
        String good = query(xml, "rs-1", key, RSA_SHA256);
        List<Map<String, Object>> run = capture(good, null, trusted);
        check(s22(run, fp).startsWith("pass:"), "Redirect: a valid detached signature passes S22 (" + s22(run, fp) + ")");
        check("HTTP-Redirect".equals(meta(run, "SAMLBinding")) && "valid".equals(meta(run, "ResponseSignatureStatus"))
                && "root".equals(meta(run, "ResponseSignatureCovers")) && fp.equals(meta(run, "ResponseSignatureSigner")),
                "Redirect: detached status valid, covers the root, signer fingerprint recorded");
        String wire = Json.write(run);
        String sigValue = URLDecoder.decode(good.substring(good.indexOf("&Signature=") + 11), "UTF-8");
        check(!wire.contains(sigValue) && !wire.contains(good.substring(good.indexOf("&Signature=") + 11))
                        && !wire.contains(SamlTest.redirectEncode(xml)),
                "Redirect: the raw Signature value and the SAMLResponse are not in the recorded event");

        // 2. a bad detached signature: the signature covers RelayState rs-1, the message says rs-2
        String forged = good.replace("RelayState=rs-1", "RelayState=rs-2");
        check(s22(capture(forged, null, trusted), fp).startsWith("fail:"), "Redirect: a bad detached signature is an S22 violation");

        // 3. no Signature parameter: an S22 violation under the same rule as an unsigned POST Response
        String unsignedQuery = good.substring(0, good.indexOf("&Signature="));
        List<Map<String, Object>> noSig = capture(unsignedQuery, null, trusted);
        check(s22(noSig, fp).startsWith("fail:"), "Redirect: without a Signature parameter S22 fails (" + s22(noSig, fp) + ")");

        // 4. an enveloped XML-DSig in the Response does not stand in for the detached signature
        String enveloped = SamlTest.sign(xml, key, cert);
        String envQuery = "SAMLResponse=" + URLEncoder.encode(SamlTest.redirectEncode(enveloped), "UTF-8") + "&RelayState=rs-1";
        check(s22(capture(envQuery, null, trusted), fp).startsWith("fail:"), "Redirect: an enveloped signature alone is an S22 violation");

        // 5. no trusted signer configured for the Logger: the detached signature is not verified
        check(s22(capture(good, null, new ArrayList<>()), fp).startsWith("fail:"), "Redirect: no configured certificate, S22 fails");

        // 6. the signature is valid but the deployment trusts another fingerprint: S22 fails at the Checker
        check(s22(run, "0000").startsWith("fail:"), "Redirect: a signer that the model does not trust fails S22");

        // 7. a POST login with an enveloped signature: S22 passes, as before, with the same fields
        String form = "SAMLResponse=" + URLEncoder.encode(SamlTest.postEncode(SamlTest.sign(xml, key, cert)), "UTF-8") + "&RelayState=rs-1";
        List<Map<String, Object>> post = capture(null, form, trusted);
        check(s22(post, fp).startsWith("pass:"), "POST: a valid enveloped signature passes S22 (" + s22(post, fp) + ")");
        check(meta(post, "SAMLBinding") == null && "valid".equals(meta(post, "ResponseSignatureStatus"))
                && "root".equals(meta(post, "ResponseSignatureCovers")) && fp.equals(meta(post, "ResponseSignatureSigner")),
                "POST: the Response signature fields are the enveloped ones, no binding field");

        // 8. presence of the detached signature (S31): Signature and SigAlg, once each
        check("present".equals(meta(run, "RedirectSignature")) && "pass".equals(status(run, fp, "S31")), "Redirect: Signature and SigAlg in the query, S31 passes");
        check("absent".equals(meta(noSig, "RedirectSignature")) && "fail".equals(status(noSig, fp, "S31")), "Redirect: no Signature parameter, S31 fails");
        List<Map<String, Object>> noAlg = capture(good.replace("&SigAlg=" + URLEncoder.encode(RSA_SHA256, "UTF-8"), ""), null, trusted);
        check("malformed".equals(meta(noAlg, "RedirectSignature")) && "fail".equals(status(noAlg, fp, "S31")), "Redirect: Signature without SigAlg, S31 fails");
        List<Map<String, Object>> twice = capture(good + "&Signature=AAAA", null, trusted);
        check("malformed".equals(meta(twice, "RedirectSignature")), "Redirect: two Signature parameters are not a detached signature");
        check(meta(post, "RedirectSignature") == null && "not evaluable".equals(status(post, fp, "S31")), "POST: no RedirectSignature, S31 not evaluable");

        // 9. the Logger records the validity and the confirmation method of the Assertion without configuration
        String limited = SamlTest.timed("urn:oasis:names:tc:SAML:2.0:cm:bearer", "1970-01-01T00:00:00Z", "2099-01-01T00:00:00Z");
        List<Map<String, Object>> old = capture(null, "SAMLResponse=" + URLEncoder.encode(SamlTest.postEncode(limited), "UTF-8") + "&RelayState=rs-1", trusted);
        check("expired".equals(meta(old, "AssertionTime")) && "bearer".equals(meta(old, "SubjectConfirmationMethod"))
                && "fail".equals(status(old, fp, "S27")) && "pass".equals(status(old, fp, "S29")), "POST: an expired bearer Assertion is recorded as expired, S27 fails, S29 passes");

        System.out.println(failures == 0 ? "ALL REDIRECT TESTS PASSED" : failures + " REDIRECT TEST(S) FAILED");
        if (failures > 0) System.exit(1);
    }
}
