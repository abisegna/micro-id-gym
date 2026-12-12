package eu.fbk.msclogger;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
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

    private Saml() {}

    /** Fields of the signature analysis of a Response (see the class comment). */
    static final java.util.List<String> SIGNATURE_FIELDS = java.util.List.of("SignatureAnalysis", "AssertionCount",
            "ResponseSignatureStatus", "ResponseSignatureCovers", "ResponseSignatureSigner",
            "AssertionSignatureStatus", "AssertionSignatureCovers", "AssertionSignatureSigner",
            "IdentityOutsideSignature");

    static boolean isSamlParameter(String name) {
        return name.equals("SAMLRequest") || name.equals("SAMLResponse");   // SAMLart (HTTP-Artifact) is a plain field
    }

    /** Fields of the encoded SAML message; {"SAMLMessage": "undecodable"} if it cannot be decoded. */
    static Map<String, String> fields(String encoded, boolean redirectBinding) {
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
        messageFields(d, d.getDocumentElement(), out);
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
                messageFields(d, inner, out);
                out.put("EmbeddedMessage", inner.getLocalName());
            }
            out.put("SAMLMessage", "ArtifactResponse");
            out.put("ArtifactResponseID", msg.getAttribute("ID"));
            if (msg.hasAttribute("InResponseTo")) out.put("ArtifactResponseInResponseTo", msg.getAttribute("InResponseTo"));
            if (ai != null) out.put("ArtifactResponseIssuer", ai.getTextContent().trim());
        } else {
            messageFields(d, msg, out);
            Element art = child(msg, PROTOCOL_NS, "Artifact");
            if (art != null) out.put("Artifact", art.getTextContent().trim());
        }
        return out;
    }

    /** The fields of one SAML protocol message (the root of a decoded parameter, or a message carried in SOAP). */
    private static void messageFields(Document d, Element root, Map<String, String> out) {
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
        if ("Response".equals(root.getLocalName())) signatures(d, root, out);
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
        } else if (child(root, ASSERTION_NS, "EncryptedAssertion") != null) {
            out.put("Assertion", "encrypted");
        }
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
        out.put("IdentityOutsideSignature", String.valueOf(identityOutsideSignature(d, root, assertion, out)));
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
        return saml || formPost ? all : out;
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
