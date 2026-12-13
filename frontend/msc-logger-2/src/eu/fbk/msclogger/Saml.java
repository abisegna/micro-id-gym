package eu.fbk.msclogger;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.Inflater;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

/**
 * Structural enrichment of SAML 2.0 messages (Phase 2): decodes the value of a SAMLRequest or SAMLResponse parameter
 * (Base64, and raw DEFLATE for the HTTP-Redirect binding) and extracts the fields that a reference model can
 * constrain. The XML is parsed with DTDs and external entities disabled. For a Response, the XML signatures of the
 * Response and of its Assertion are verified with the certificate that each signature carries in its KeyInfo; the
 * Logger records whether each signature is valid, which element it covers and the SHA-256 fingerprint of the
 * certificate, the number of Assertion elements in the document, and the number of identity-bearing elements that
 * lie outside a signed element (XML signature wrapping). Whether that certificate is trusted for the
 * Issuer is decided by the Checker, from the reference model (SAML Core, Section 5; SAML Profiles, Section 4.1.4.3).
 */
final class Saml {
    static final String PROTOCOL_NS = "urn:oasis:names:tc:SAML:2.0:protocol";
    static final String ASSERTION_NS = "urn:oasis:names:tc:SAML:2.0:assertion";
    static final String DSIG_NS = "http://www.w3.org/2000/09/xmldsig#";
    // WS-Federation 1.2 passive requestor profile / WS-Trust: the sign-in response (wa=wsignin1.0) carries a
    // RequestSecurityTokenResponse whose RequestedSecurityToken is a SAML assertion (WS-Trust 1.2 and 1.3).
    static final String WST12_NS = "http://schemas.xmlsoap.org/ws/2005/02/trust";
    static final String WST13_NS = "http://docs.oasis-open.org/ws-sx/ws-trust/200512";

    private Saml() {}

    /** Fields of the signature analysis of a Response (see the class comment). */
    static final java.util.List<String> SIGNATURE_FIELDS = java.util.List.of("SignatureAnalysis", "AssertionCount",
            "ResponseSignatureStatus", "ResponseSignatureCovers", "ResponseSignatureSigner",
            "AssertionSignatureStatus", "AssertionSignatureCovers", "AssertionSignatureSigner",
            "IdentityOutsideSignature", "SAMLBinding",
            // derived from the Assertion and from the query of an HTTP-Redirect message; no secret: always recorded
            "AssertionTime", "SubjectConfirmationMethod", "RedirectSignature");

    static boolean isSamlParameter(String name) {
        return name.equals("SAMLRequest") || name.equals("SAMLResponse");   // SAMLart (HTTP-Artifact) is a plain field
    }

    /** The WS-Federation sign-in response parameter that carries the security token (WS-Federation 1.2, Section 13). */
    static boolean isWsFedParameter(String name) {
        return name.equals("wresult");
    }

    /**
     * Fields of a WS-Federation sign-in response token (the value of the {@code wresult} parameter): a
     * RequestSecurityTokenResponse (WS-Trust 1.2 / 1.3) whose RequestedSecurityToken is a SAML 2.0 assertion
     * delivered through the browser (WS-Federation 1.2 passive requestor profile, Section 13). The same signature
     * analysis as for a SAML Response is run on the embedded assertion(s): the number of assertions in the document,
     * and, for the assertion that a valid self-referential signature covers, the status, coverage, signer
     * fingerprint, and the NameID of its Subject (SignedSubjectNameID); plus the token's Issuer and Audience. The
     * identity-bearing elements that lie outside the signed assertion are counted (XML signature wrapping /
     * signature relocation, the flaw of GHSA-5wrg-8fxp-cx9r). Whether the signer is trusted is decided by the
     * Checker. Empty if the value is not a RequestSecurityTokenResponse carrying a SAML 2.0 assertion.
     */
    static Map<String, String> wsFedFields(String wresult) {
        Map<String, String> out = new LinkedHashMap<>();
        Document d = wresult == null ? null : parseXml(wresult.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        if (d == null) return out;
        Element root = d.getDocumentElement();
        // Locate the RequestedSecurityToken (WS-Trust 1.2 or 1.3), directly or inside a RequestSecurityTokenResponse(Collection).
        Element rst = first(root, WST12_NS, "RequestedSecurityToken");
        if (rst == null) rst = first(root, WST13_NS, "RequestedSecurityToken");
        if (rst == null) return out;
        Element token = null;
        for (Node c = rst.getFirstChild(); c != null; c = c.getNextSibling())
            if (c instanceof Element && ASSERTION_NS.equals(c.getNamespaceURI()) && "Assertion".equals(c.getLocalName())) { token = (Element) c; break; }
        if (token == null) return out;                             // only SAML 2.0 assertions are analysed here
        out.put("SAMLMessage", "RequestSecurityTokenResponse");
        Element issuer = child(token, ASSERTION_NS, "Issuer");
        if (issuer != null) out.put("Issuer", issuer.getTextContent().trim());
        Element audience = first(token, ASSERTION_NS, "Audience");
        if (audience != null) out.put("Audience", audience.getTextContent().trim());
        wsFedSignatures(d, out);
        return out;
    }

    /**
     * Signature analysis of a WS-Federation token document, mirroring {@link #signatures}: the number of SAML 2.0
     * assertions in the document, and, for the assertion that a valid signature on its own direct-child Signature
     * covers (its single Reference naming that assertion by ID), the AssertionSignature* fields, the count of
     * identity-bearing elements that lie outside that assertion (signature wrapping), and the NameID of its signed
     * Subject. There is no Response-level signature in WS-Federation, so no Response* field is produced.
     */
    private static void wsFedSignatures(Document d, Map<String, String> out) {
        markIds(d.getDocumentElement());
        out.put("SignatureAnalysis", "done");
        NodeList all = d.getElementsByTagNameNS(ASSERTION_NS, "Assertion");
        out.put("AssertionCount", String.valueOf(all.getLength()));
        Element signed = null;                                     // the assertion a valid self-referential signature covers
        for (int i = 0; i < all.getLength(); i++) {
            Element a = (Element) all.item(i);
            Element sig = child(a, DSIG_NS, "Signature");
            if (sig == null) continue;
            Map<String, String> probe = new LinkedHashMap<>();
            verify(sig, a, "Assertion", probe);
            if ("valid".equals(probe.get("AssertionSignatureStatus")) && "assertion".equals(probe.get("AssertionSignatureCovers"))) {
                out.putAll(probe); signed = a; break;
            }
            out.putAll(probe);                                     // record the status of the first signature even if not valid/covering
        }
        if (signed == null) { out.put("IdentityOutsideSignature", "0"); return; }
        // identity-bearing elements outside the covered assertion (same rule as identityOutsideSignature)
        int outside = 0;
        for (String name : new String[]{"Assertion", "Subject", "NameID", "AttributeStatement"}) {
            NodeList nl = d.getElementsByTagNameNS(ASSERTION_NS, name);
            for (int i = 0; i < nl.getLength(); i++) {
                Element el = (Element) nl.item(i);
                if (el != signed && !isDescendant(signed, el)) outside++;
            }
        }
        out.put("IdentityOutsideSignature", String.valueOf(outside));
        // the principal the signed content asserts (SAML Core 2.4.1, 5.4; same field as the SAML Response path)
        Element subject = child(signed, ASSERTION_NS, "Subject");
        Element nameId = subject == null ? null : child(subject, ASSERTION_NS, "NameID");
        if (nameId != null) out.put("SignedSubjectNameID", nameId.getTextContent().trim());
    }

    /** Fields of the encoded SAML message; {"SAMLMessage": "undecodable"} if it cannot be decoded. */
    static Map<String, String> fields(String encoded, boolean redirectBinding) {
        return fields(encoded, redirectBinding, null);
    }

    /**
     * Fields of the encoded SAML message, as {@link #fields(String, boolean)}. For a Response received through the
     * HTTP-Redirect binding, {@code redirect} is its detached signature (SAML Bindings, Section 3.4.4.1), which is the
     * only signature that the Response's signature fields then describe; null for any other message.
     */
    static Map<String, String> fields(String encoded, boolean redirectBinding, Redirect redirect) {
        Map<String, String> out = new LinkedHashMap<>();
        byte[] raw;
        try {
            raw = Base64.getMimeDecoder().decode(encoded.trim());
        } catch (IllegalArgumentException ex) {
            out.put("SAMLMessage", "undecodable");
            return out;
        }
        Document d = redirectBinding ? parse(inflate(raw)) : null;
        if (d == null) d = parse(raw);
        if (d == null && !redirectBinding) d = parse(inflate(raw));
        if (d == null) {
            out.put("SAMLMessage", "undecodable");
            return out;
        }
        messageFields(d, d.getDocumentElement(), out, redirect);
        return out;
    }

    static final String SOAP_NS = "http://schemas.xmlsoap.org/soap/envelope/";

    /**
     * Fields of a SAML SOAP message of the HTTP-Artifact binding (SAML Bindings, Section 3.6; SAML Core, Section 3.5):
     * an ArtifactResolve (SAMLMessage, ID, Destination, Issuer, Artifact) or an ArtifactResponse, whose embedded
     * message is decoded as a Response sent through the browser (Issuer, InResponseTo, Destination, the signature
     * analysis, ...), with SAMLMessage = ArtifactResponse, EmbeddedMessage = its local name, and the ArtifactResponse's
     * own ID, InResponseTo and Issuer as ArtifactResponseID, ArtifactResponseInResponseTo and ArtifactResponseIssuer.
     * Empty if the body is not a SOAP envelope with a SAML message.
     */
    static Map<String, String> soapFields(String body) {
        Map<String, String> out = new LinkedHashMap<>();
        Document d = body == null ? null : parseXml(body.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        if (d == null || !"Envelope".equals(d.getDocumentElement().getLocalName())
                || !SOAP_NS.equals(d.getDocumentElement().getNamespaceURI())) return out;
        Element bodyEl = child(d.getDocumentElement(), SOAP_NS, "Body");
        Element msg = null;
        if (bodyEl != null) for (Node c = bodyEl.getFirstChild(); c != null; c = c.getNextSibling()) if (c instanceof Element) { msg = (Element) c; break; }
        if (msg == null || !PROTOCOL_NS.equals(msg.getNamespaceURI())) return out;
        if ("ArtifactResponse".equals(msg.getLocalName())) {
            Element inner = null;
            for (Node c = msg.getFirstChild(); c != null; c = c.getNextSibling())
                if (c instanceof Element && PROTOCOL_NS.equals(c.getNamespaceURI()) && !"Status".equals(c.getLocalName())
                        && !"Extensions".equals(c.getLocalName())) { inner = (Element) c; break; }
            Element ai = child(msg, ASSERTION_NS, "Issuer");
            if (inner != null) {
                messageFields(d, inner, out, null);
                out.put("EmbeddedMessage", inner.getLocalName());
            }
            out.put("SAMLMessage", "ArtifactResponse");
            out.put("ArtifactResponseID", msg.getAttribute("ID"));
            if (msg.hasAttribute("InResponseTo")) out.put("ArtifactResponseInResponseTo", msg.getAttribute("InResponseTo"));
            if (ai != null) out.put("ArtifactResponseIssuer", ai.getTextContent().trim());
        } else {
            messageFields(d, msg, out, null);
            Element art = child(msg, PROTOCOL_NS, "Artifact");
            if (art != null) out.put("Artifact", art.getTextContent().trim());
        }
        return out;
    }

    /** The fields of one SAML protocol message (the root of a decoded parameter, or a message carried in SOAP). */
    private static void messageFields(Document d, Element root, Map<String, String> out, Redirect redirect) {
        out.put("SAMLMessage", root.getLocalName());
        for (String a : new String[]{"ID", "InResponseTo", "Destination", "AssertionConsumerServiceURL", "ProtocolBinding"})
            if (root.hasAttribute(a)) out.put(a, root.getAttribute(a));
        Element issuer = child(root, ASSERTION_NS, "Issuer");
        if (issuer != null) out.put("Issuer", issuer.getTextContent().trim());
        Element status = child(root, PROTOCOL_NS, "Status");
        Element code = status == null ? null : child(status, PROTOCOL_NS, "StatusCode");
        if (code != null) {
            String v = code.getAttribute("Value");
            out.put("StatusCode", v.substring(v.lastIndexOf(':') + 1));
        }
        if (child(root, DSIG_NS, "Signature") != null) out.put("ResponseSignature", "present");
        if ("Response".equals(root.getLocalName())) {
            if (redirect == null) signatures(d, root, out);
            else redirectSignatures(d, root, out, redirect);
        }
        Element assertion = child(root, ASSERTION_NS, "Assertion");
        if (assertion != null) {
            out.put("Assertion", "present");
            if (child(assertion, DSIG_NS, "Signature") != null) out.put("AssertionSignature", "present");
            Element audience = first(assertion, ASSERTION_NS, "Audience");
            if (audience != null) out.put("Audience", audience.getTextContent().trim());
            Element scd = first(assertion, ASSERTION_NS, "SubjectConfirmationData");
            if (scd != null) {
                if (scd.hasAttribute("Recipient")) out.put("Recipient", scd.getAttribute("Recipient"));
                if (scd.hasAttribute("InResponseTo")) out.put("SubjectInResponseTo", scd.getAttribute("InResponseTo"));
            }
            confirmation(assertion, out);
        } else if (child(root, ASSERTION_NS, "EncryptedAssertion") != null) {
            out.put("Assertion", "encrypted");
        }
    }

    static final String BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

    /**
     * Subject confirmation and validity limits of a readable Assertion (SAML Profiles, Sections 4.1.4.2 and 4.1.4.3;
     * SAML Core, Sections 2.4.1.1 and 2.5.1.2). SubjectConfirmationMethod is "bearer" if a SubjectConfirmation of the
     * Subject has the bearer Method, otherwise the last segment of the methods found, joined by commas, or "none".
     * SubjectNotOnOrAfter is the latest NotOnOrAfter of the bearer SubjectConfirmationData (the one of the other
     * confirmations if there is no bearer one), ConditionsNotOnOrAfter the one of Conditions; both as written.
     * {@link #validity} turns them into AssertionTime at the time of the message.
     */
    private static void confirmation(Element assertion, Map<String, String> out) {
        Element subject = child(assertion, ASSERTION_NS, "Subject");
        java.util.List<String> methods = new java.util.ArrayList<>();
        String bearerLimit = null, otherLimit = null;
        boolean bearer = false;
        if (subject != null)
            for (Node n = subject.getFirstChild(); n != null; n = n.getNextSibling()) {
                if (!(n instanceof Element) || !ASSERTION_NS.equals(n.getNamespaceURI()) || !"SubjectConfirmation".equals(n.getLocalName())) continue;
                Element sc = (Element) n;
                String m = sc.getAttribute("Method");
                Element data = child(sc, ASSERTION_NS, "SubjectConfirmationData");
                String limit = data != null && data.hasAttribute("NotOnOrAfter") ? data.getAttribute("NotOnOrAfter") : null;
                if (BEARER.equals(m)) { bearer = true; bearerLimit = later(bearerLimit, limit); }
                else { if (!m.isEmpty()) methods.add(m.substring(m.lastIndexOf(':') + 1)); otherLimit = later(otherLimit, limit); }
            }
        out.put("SubjectConfirmationMethod", bearer ? "bearer" : methods.isEmpty() ? "none" : String.join(",", methods));
        String limit = bearer ? bearerLimit : otherLimit;
        if (limit != null) out.put("SubjectNotOnOrAfter", limit);
        Element conditions = child(assertion, ASSERTION_NS, "Conditions");
        if (conditions != null && conditions.hasAttribute("NotOnOrAfter")) out.put("ConditionsNotOnOrAfter", conditions.getAttribute("NotOnOrAfter"));
    }

    /** The later of two xs:dateTime values (a null or unreadable one loses); null if both are null. */
    private static String later(String a, String b) {
        if (a == null) return b;
        if (b == null) return a;
        long ta = instant(a), tb = instant(b);
        return tb > ta ? b : a;
    }

    /** Milliseconds of an xs:dateTime (SAML Core, Section 1.3.3: UTC), or -1 if it cannot be read. */
    static long instant(String dateTime) {
        try {
            String t = dateTime.trim();
            if (!t.endsWith("Z") && !t.matches(".*[+-]\\d\\d:\\d\\d$")) t = t + "Z";
            return java.time.OffsetDateTime.parse(t).toInstant().toEpochMilli();
        } catch (RuntimeException ex) {
            return -1;
        }
    }

    /**
     * Adds AssertionTime to the fields of a message, from SubjectNotOnOrAfter and ConditionsNotOnOrAfter and the time
     * {@code now} at which the message was captured (milliseconds): "expired" if one of the two limits has passed
     * (SAML Profiles, Section 4.1.4.3: the NotOnOrAfter of the bearer SubjectConfirmationData; SAML Core, Section
     * 2.5.1.2: the one of Conditions), "valid" otherwise. Not added if the message states no limit that can be read
     * (no Assertion, an encrypted one, no NotOnOrAfter) or the time of capture is unknown.
     */
    static Map<String, String> validity(Map<String, String> fields, long now) {
        if (now <= 0) return fields;
        boolean any = false, expired = false;
        for (String k : new String[]{"SubjectNotOnOrAfter", "ConditionsNotOnOrAfter"}) {
            long t = fields.get(k) == null ? -1 : instant(fields.get(k));
            if (t < 0) continue;
            any = true;
            if (t <= now) expired = true;
        }
        if (any) fields.put("AssertionTime", expired ? "expired" : "valid");
        return fields;
    }

    /**
     * The detached signature of an HTTP-Redirect message (SAML Bindings, Section 3.4.4.1): the signature is a query
     * parameter, not an XML-DSig element of the message. It signs, with the key of the IdP, the string
     * {@code SAMLResponse=value&RelayState=value&SigAlg=value} (RelayState only if present), where each value is as
     * sent, percent-encoded. {@code signed} is that string, or null if a parameter occurs more than once or SigAlg
     * is missing; {@code sigAlg} is the SigAlg URI, percent-decoded; {@code signature} is the Signature parameter as
     * sent, or null if absent. {@code trusted} are the certificates of the IdP that the deployment trusts to sign.
     */
    static final class Redirect {
        final String signed, sigAlg, signature;
        final java.util.List<java.security.cert.X509Certificate> trusted;

        Redirect(String signed, String sigAlg, String signature, java.util.List<java.security.cert.X509Certificate> trusted) {
            this.signed = signed; this.sigAlg = sigAlg; this.signature = signature; this.trusted = trusted;
        }
    }

    /** RSA signature algorithms of the HTTP-Redirect binding (SAML Bindings, Section 3.4.4.1; XML-DSig, Section 6.4). */
    static final Map<String, String> REDIRECT_ALGORITHMS = Map.of(
            "http://www.w3.org/2000/09/xmldsig#rsa-sha1", "SHA1withRSA",
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "SHA256withRSA",
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", "SHA384withRSA",
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", "SHA512withRSA");

    /**
     * Fields of a SAML Response received through the HTTP-Redirect binding, from the raw query string as sent (so that
     * the detached signature is checked over the bytes that were signed). The Response is decoded as in
     * {@link #fields(String, boolean)}; its signature fields are those of the detached signature, and never those of
     * an XML-DSig element of the message. Empty if the query holds no SAMLResponse.
     */
    static Map<String, String> redirectResponseFields(String query, java.util.List<java.security.cert.X509Certificate> trusted) {
        Map<String, String> out = new LinkedHashMap<>();
        String encoded = HttpExchange.parseForm(query).get("SAMLResponse");
        if (encoded == null) return out;
        Map<String, String> raw = new LinkedHashMap<>();
        Map<String, Integer> count = new LinkedHashMap<>();
        if (query != null) for (String kv : query.split("&")) {
            if (kv.isEmpty()) continue;
            int e = kv.indexOf('=');
            String k = e < 0 ? kv : kv.substring(0, e);
            count.merge(k, 1, Integer::sum);
            raw.putIfAbsent(k, e < 0 ? "" : kv.substring(e + 1));
        }
        // a parameter that occurs twice has no single signed value: the detached signature then cannot be valid
        boolean single = true;
        for (String n : new String[]{"SAMLResponse", "RelayState", "SigAlg", "Signature"}) single &= count.getOrDefault(n, 0) <= 1;
        String signed = null;
        if (single && raw.containsKey("SAMLResponse") && (!raw.containsKey("Signature") || raw.containsKey("SigAlg"))) {
            signed = "SAMLResponse=" + raw.get("SAMLResponse")
                    + (raw.containsKey("RelayState") ? "&RelayState=" + raw.get("RelayState") : "")
                    + "&SigAlg=" + raw.getOrDefault("SigAlg", "");
        }
        String sigAlg = raw.containsKey("SigAlg") ? percentDecode(raw.get("SigAlg")) : null;
        Map<String, String> fields = fields(encoded, true, new Redirect(signed, sigAlg, raw.get("Signature"),
                trusted == null ? new java.util.ArrayList<>() : trusted));
        fields.put("SAMLBinding", "HTTP-Redirect");   // the Checker then evaluates S22 on the detached signature only
        // whether the query carries the detached signature as the binding defines it: Signature and SigAlg, once each
        fields.put("RedirectSignature", !raw.containsKey("Signature") ? "absent" : single && raw.containsKey("SigAlg") ? "present" : "malformed");
        return fields;
    }

    /** Coverage and identity fields of a Response received through the HTTP-Redirect binding (see the Redirect class). */
    private static void redirectSignatures(Document d, Element root, Map<String, String> out, Redirect redirect) {
        out.put("SignatureAnalysis", "done");
        out.put("AssertionCount", String.valueOf(d.getElementsByTagNameNS(ASSERTION_NS, "Assertion").getLength()));
        detachedSignature(redirect, out);
        coverage(d, root, child(root, ASSERTION_NS, "Assertion"), out);
    }

    /**
     * Verifies the detached signature of an HTTP-Redirect Response with each certificate that the deployment trusts,
     * and records ResponseSignatureStatus (valid / invalid / no key), ResponseSignatureCovers (root: the signature
     * covers the whole message) and, if valid, ResponseSignatureSigner (fingerprint of the certificate). If the
     * message has no Signature parameter, nothing is recorded, as for an unsigned POST Response: S22 then fails.
     */
    private static void detachedSignature(Redirect redirect, Map<String, String> out) {
        if (redirect.signature == null) return;
        String status = "invalid", signer = null;
        String alg = redirect.sigAlg == null ? null : REDIRECT_ALGORITHMS.get(redirect.sigAlg);
        byte[] sig = null;
        try {
            sig = Base64.getMimeDecoder().decode(percentDecode(redirect.signature));
        } catch (IllegalArgumentException ex) {
            sig = null;
        }
        if (redirect.trusted.isEmpty()) status = "no key";
        else if (alg != null && sig != null && redirect.signed != null)
            for (java.security.cert.X509Certificate cert : redirect.trusted) {
                try {
                    java.security.Signature v = java.security.Signature.getInstance(alg);
                    v.initVerify(cert.getPublicKey());
                    v.update(redirect.signed.getBytes(StandardCharsets.UTF_8));
                    if (v.verify(sig)) { status = "valid"; signer = fingerprint(cert); break; }
                } catch (Exception ex) {
                    // not verified with this certificate (wrong key type or signature): try the next one
                }
            }
        out.put("ResponseSignatureStatus", status);
        out.put("ResponseSignatureCovers", "root");
        if (signer != null) out.put("ResponseSignatureSigner", signer);
    }

    /** Decodes the %XX escapes of a query value only; a '+' stays a '+' (the Signature is Base64, not a form). */
    static String percentDecode(String s) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%' && i + 2 < s.length() && Character.digit(s.charAt(i + 1), 16) >= 0 && Character.digit(s.charAt(i + 2), 16) >= 0) {
                b.append((char) (Character.digit(s.charAt(i + 1), 16) * 16 + Character.digit(s.charAt(i + 2), 16)));
                i += 2;
            } else b.append(c);
        }
        return b.toString();
    }

    /** Signature analysis of a Response: see the class comment. */
    private static void signatures(Document d, Element root, Map<String, String> out) {
        markIds(root);
        out.put("SignatureAnalysis", "done");
        out.put("AssertionCount", String.valueOf(d.getElementsByTagNameNS(ASSERTION_NS, "Assertion").getLength()));
        Element rs = child(root, DSIG_NS, "Signature");
        if (rs != null) verify(rs, root, "Response", out);
        Element assertion = child(root, ASSERTION_NS, "Assertion");
        Element as = assertion == null ? null : child(assertion, DSIG_NS, "Signature");
        if (as != null) verify(as, assertion, "Assertion", out);
        coverage(d, root, assertion, out);
    }

    /** The coverage fields of a Response, from the signature statuses already recorded in {@code out}. */
    private static void coverage(Document d, Element root, Element assertion, Map<String, String> out) {
        out.put("IdentityOutsideSignature", String.valueOf(identityOutsideSignature(d, root, assertion, out)));
        // The principal that the signed content asserts: the NameID of the Subject of the Assertion, recorded only if
        // a valid signature covers that Assertion (its own, or the one of the whole Response). It is the identity that
        // the Relying Party may serve after the login (SAML Core, Sections 2.4.1 and 5.4; SAML Profiles, Sections
        // 4.1.4.2-4.1.4.3). Not a signature-analysis field: it names a user, so it is recorded only if the
        // configuration lists it among the metadata.
        boolean covered = ("valid".equals(out.get("ResponseSignatureStatus")) && "root".equals(out.get("ResponseSignatureCovers")))
                || ("valid".equals(out.get("AssertionSignatureStatus")) && "assertion".equals(out.get("AssertionSignatureCovers")));
        Element subject = assertion == null ? null : child(assertion, ASSERTION_NS, "Subject");
        Element nameId = subject == null ? null : child(subject, ASSERTION_NS, "NameID");
        if (covered && nameId != null) out.put("SignedSubjectNameID", nameId.getTextContent().trim());
    }

    /**
     * Number of identity-bearing elements (Assertion, Subject, NameID, AttributeStatement) that lie outside every
     * element whose valid signature covers it. A signature that covers the whole Response leaves nothing outside; a
     * signature that covers only the Assertion is wrapped if identity content sits elsewhere in the document, since
     * the Relying Party may read a Subject or a NameID that the signature does not protect (XML signature wrapping).
     * Returns 0 when no valid signature covers the Response or an Assertion (C22 then fails on other grounds).
     */
    private static int identityOutsideSignature(Document d, Element root, Element assertion, Map<String, String> out) {
        java.util.List<Element> covered = new java.util.ArrayList<>();
        if ("valid".equals(out.get("ResponseSignatureStatus")) && "root".equals(out.get("ResponseSignatureCovers")))
            covered.add(root);
        if (assertion != null && "valid".equals(out.get("AssertionSignatureStatus"))
                && "assertion".equals(out.get("AssertionSignatureCovers")))
            covered.add(assertion);
        if (covered.isEmpty()) return 0;
        int outside = 0;
        for (String name : new String[]{"Assertion", "Subject", "NameID", "AttributeStatement"}) {
            NodeList nl = d.getElementsByTagNameNS(ASSERTION_NS, name);
            for (int i = 0; i < nl.getLength(); i++) {
                Element el = (Element) nl.item(i);
                boolean inside = false;
                for (Element cov : covered)
                    if (cov == el || isDescendant(cov, el)) { inside = true; break; }
                if (!inside) outside++;
            }
        }
        return outside;
    }

    private static boolean isDescendant(Element ancestor, Node node) {
        for (Node p = node.getParentNode(); p != null; p = p.getParentNode()) if (p == ancestor) return true;
        return false;
    }

    private static void markIds(Element e) {
        if (e.hasAttribute("ID")) e.setIdAttribute("ID", true);
        for (Node c = e.getFirstChild(); c != null; c = c.getNextSibling()) if (c instanceof Element) markIds((Element) c);
    }

    /** Verifies {@code sig}; records Status (valid / invalid / no key), Covers (the signed element or "other") and Signer. */
    private static void verify(Element sig, Element parent, String prefix, Map<String, String> out) {
        String status = "invalid", covers = "other", signer = null;
        try {
            java.security.cert.X509Certificate cert = null;
            NodeList certs = sig.getElementsByTagNameNS(DSIG_NS, "X509Certificate");
            if (certs.getLength() > 0)
                cert = (java.security.cert.X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509")
                        .generateCertificate(new ByteArrayInputStream(Base64.getMimeDecoder().decode(certs.item(0).getTextContent().trim())));
            NodeList refs = sig.getElementsByTagNameNS(DSIG_NS, "Reference");
            if (refs.getLength() == 1 && ("#" + parent.getAttribute("ID")).equals(((Element) refs.item(0)).getAttribute("URI"))
                    && !parent.getAttribute("ID").isEmpty())
                covers = prefix.equals("Response") ? "root" : "assertion";
            if (cert == null) status = "no key";
            else {
                signer = fingerprint(cert);
                javax.xml.crypto.dsig.dom.DOMValidateContext ctx = new javax.xml.crypto.dsig.dom.DOMValidateContext(cert.getPublicKey(), sig);
                ctx.setProperty("org.jcp.xml.dsig.secureValidation", Boolean.TRUE);
                javax.xml.crypto.dsig.XMLSignature xs = javax.xml.crypto.dsig.XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);
                if (xs.validate(ctx)) status = "valid";
            }
        } catch (Exception ex) {
            status = "invalid";
        }
        out.put(prefix + "SignatureStatus", status);
        out.put(prefix + "SignatureCovers", covers);
        if (signer != null) out.put(prefix + "SignatureSigner", signer);
    }

    static String fingerprint(java.security.cert.X509Certificate cert) throws Exception {
        byte[] h = java.security.MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
        StringBuilder b = new StringBuilder();
        for (byte x : h) b.append(String.format("%02x", x));
        return b.toString();
    }

    private static final Pattern INPUT = Pattern.compile("<input\\b[^>]*>", Pattern.CASE_INSENSITIVE);
    private static final Pattern NAME = Pattern.compile("\\bname\\s*=\\s*\"([^\"]*)\"", Pattern.CASE_INSENSITIVE);
    private static final Pattern VALUE = Pattern.compile("\\bvalue\\s*=\\s*\"([^\"]*)\"", Pattern.CASE_INSENSITIVE);

    /** Hidden fields of an HTML form that posts a SAML message (HTTP-POST binding), name to unescaped value. */
    static Map<String, String> formFields(String html) {
        Map<String, String> out = new LinkedHashMap<>();
        if (html == null) return out;
        Map<String, String> all = new LinkedHashMap<>();
        Matcher m = INPUT.matcher(html);
        while (m.find()) {
            Matcher n = NAME.matcher(m.group()), v = VALUE.matcher(m.group());
            if (n.find() && v.find()) all.put(n.group(1), unescape(v.group(1)));
        }
        // SAML POST binding, or the OAuth 2.0 Form Post Response Mode (OpenID Foundation, 2015): an authorization
        // response whose parameters are the hidden fields of a form that the browser posts to the Client
        boolean saml = html.contains("SAMLResponse") || html.contains("SAMLRequest") || all.containsKey("SAMLart");   // SAMLart: HTTP-Artifact (v2)
        boolean formPost = all.containsKey("code") || all.containsKey("id_token") || all.containsKey("error");
        boolean wsfed = all.containsKey("wresult");   // WS-Federation passive requestor: auto-POST of the sign-in response
        return saml || formPost || wsfed ? all : out;
    }

    private static String unescape(String s) {
        Matcher m = Pattern.compile("&#(x?)([0-9a-fA-F]+);").matcher(s);
        StringBuffer b = new StringBuffer();
        while (m.find())
            m.appendReplacement(b, Matcher.quoteReplacement(
                    String.valueOf((char) Integer.parseInt(m.group(2), m.group(1).isEmpty() ? 10 : 16))));
        m.appendTail(b);
        return b.toString().replace("&quot;", "\"").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
    }

    private static byte[] inflate(byte[] raw) {
        try {
            Inflater inf = new Inflater(true);
            inf.setInput(raw);
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            while (!inf.finished()) {
                int n = inf.inflate(buf);
                if (n == 0 && (inf.needsInput() || inf.needsDictionary())) break;
                b.write(buf, 0, n);
            }
            inf.end();
            return b.toByteArray();
        } catch (java.util.zip.DataFormatException ex) {
            return new byte[0];
        }
    }

    private static Document parse(byte[] xml) {
        Document d = parseXml(xml);
        return d != null && PROTOCOL_NS.equals(d.getDocumentElement().getNamespaceURI()) ? d : null;
    }

    /** Any well-formed XML document without DTD, or null. */
    private static Document parseXml(byte[] xml) {
        if (xml.length == 0) return null;
        try {
            DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
            f.setNamespaceAware(true);
            f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            f.setXIncludeAware(false);
            f.setExpandEntityReferences(false);
            javax.xml.parsers.DocumentBuilder db = f.newDocumentBuilder();
            db.setErrorHandler(new org.xml.sax.helpers.DefaultHandler());   // rejected documents are not printed
            return db.parse(new ByteArrayInputStream(xml));
        } catch (Exception ex) {
            return null;
        }
    }

    private static Element child(Element parent, String ns, String name) {
        for (Node c = parent.getFirstChild(); c != null; c = c.getNextSibling())
            if (c instanceof Element && ns.equals(c.getNamespaceURI()) && name.equals(c.getLocalName())) return (Element) c;
        return null;
    }

    private static Element first(Element parent, String ns, String name) {
        NodeList l = parent.getElementsByTagNameNS(ns, name);
        return l.getLength() == 0 ? null : (Element) l.item(0);
    }
}
