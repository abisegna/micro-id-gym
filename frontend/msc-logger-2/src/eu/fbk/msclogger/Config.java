package eu.fbk.msclogger;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Configuration of the logger, read from a JSON file. It holds the inputs the security expert provides:
 * the Endpoint List (Phase 1), the Field Relevance Configuration (Phase 2), the protocol-specific label
 * refinements, and the parameters to extract as metadata.
 */
public final class Config {

    /** An endpoint of the Endpoint List, together with its Field Relevance Configuration. */
    public static final class Endpoint {
        public String actor;                 // actor exposing the endpoint (e.g. "AS", "Client")
        public String host;                  // host[:port] of that actor
        public String path;                  // exact path, or prefix if it ends with '*'
        public List<String> methods = new ArrayList<>();         // expected HTTP methods (empty = any)
        public List<String> contentTypes = new ArrayList<>();    // expected request media types (empty = any)
        public List<String> requiredHeaders = new ArrayList<>(); // request headers that must be present
        public boolean notification;         // requests to this endpoint expect no protocol reply

        public boolean matches(String h, String p) {
            if (!host.equalsIgnoreCase(h)) return false;
            return path.endsWith("*") ? p.startsWith(path.substring(0, path.length() - 1)) : path.equals(p);
        }
    }

    /** A protocol-specific refinement of the generic semantic labels. */
    public static final class LabelRule {
        public String label;                 // e.g. "AuthRequest"
        public String generic;               // generic label it refines: Request, Response, Notification, Error
        public String path;                  // endpoint path (exact, or prefix with '*'); null = any
        public List<String> requiredParams = new ArrayList<>(); // metadata keys that identify the message
        // metadata keys the message must carry; if one is missing, the message keeps its label and is marked as
        // malformed, so that a missing field does not change the type of the message
        public List<String> mandatoryParams = new ArrayList<>();
        // v3: metadata keys of which at least one identifies the message (e.g. a redirect of the AS that carries a
        // code, an error or a token)
        public List<String> anyParams = new ArrayList<>();
    }

    public String protocol = "HTTP";
    public String sessionId = "default";
    public String webapp = "";               // e.g. http://localhost:5000 (empty = do not send)
    public String eventLog = "";             // JSONL file where enriched events are appended (empty = none)
    public boolean keepAnomalous = true;     // retain messages that fail Phase 2 as Unclassified events
    public String defaultSource = "User-Agent";
    public Map<String, String> listeners = new LinkedHashMap<>(); // proxy listener -> actor sending through it
    public List<Endpoint> endpoints = new ArrayList<>();
    public List<LabelRule> labels = new ArrayList<>();
    public List<String> metadata = new ArrayList<>();
    // Parameters whose values are replaced, before any output, by an HMAC-SHA256 tag under a key kept in memory for
    // one capture, so that equal values still compare equal; "redact": [] in the configuration turns redaction off.
    public static final List<String> DEFAULT_REDACT = java.util.Arrays.asList("code", "access_token", "id_token",
            "refresh_token", "client_secret", "client_assertion", "password", "code_verifier", "SAMLResponse");
    public List<String> redact = new ArrayList<>(DEFAULT_REDACT);
    // v3: JSON fields of a response that carry the URL to which a single-page app redirects the browser
    public List<String> redirectFields = new ArrayList<>();
    // Allowlist of what leaves the logger: by default the web app receives only the configured metadata parameters
    // and headers, without the body; "exportAll": true also sends the other parameters, headers, and the body
    public boolean exportAll = false;
    // Optional TLS interception for the standalone proxy (CONNECT): PKCS#12 keystore with the certificate presented
    // to the clients, and PEM certificate of the CA trusted for the upstream connections. The keystore password is
    // read from the environment variable MSC_LOGGER_TLS_PASSWORD, so that it never appears in a configuration file.
    // Tokens presented to the party that consumes them (bearer, cookie, header, parameter or JSON field): see PresentedToken.
    // Absent = no presentation is recorded.
    public PresentedToken presentedTokens;
    public String tlsKeystore = "";
    public String tlsTrust = "";
    // HTTP/2 capture in the standalone proxy (see Http2), off by default so that HTTP/1.1 clients are served as before.
    // "http2": true accepts a tunnel (CONNECT) that carries HTTP/2 in cleartext with prior knowledge, or over TLS with
    // the ALPN identifier h2 (with a "tls" section). "upstreams" maps a listener port to the host:port of the server
    // to which a cleartext HTTP/2 connection made directly to that listener is relayed (e.g. a gRPC client that has
    // no proxy setting and is given the listener as the address of the server).
    public boolean http2 = false;
    public Map<String, String> upstreams = new LinkedHashMap<>();
    // X.509 certificates (PEM or DER files, relative to the configuration file) of the IdPs that the deployment trusts
    // to sign SAML messages of the HTTP-Redirect binding. That binding carries the signature as a query parameter, and
    // the key that verifies it is not in the message, so the Logger verifies it with these certificates. The Checker
    // then decides whether the signer is trusted for the Issuer, from the fingerprints of the reference model.
    public List<java.security.cert.X509Certificate> samlSignerCertificates = new ArrayList<>();

    // PKCS#8 PEM RSA private keys of the SP (files relative to the configuration file), used only to decrypt an
    // EncryptedAssertion addressed to the SP (XML Encryption). Supplied for a test deployment only; empty by default,
    // so a message without an EncryptedAssertion, or any deployment without this list, is analysed exactly as before.
    public List<java.security.PrivateKey> samlDecryptionKeys = new ArrayList<>();

    @SuppressWarnings("unchecked")
    public static Config load(Path file) throws java.io.IOException {
        Map<String, Object> j = (Map<String, Object>) Json.parse(new String(Files.readAllBytes(file), StandardCharsets.UTF_8));
        Config c = new Config();
        c.protocol = str(j, "protocol", c.protocol);
        c.sessionId = str(j, "sessionId", c.sessionId);
        c.webapp = str(j, "webapp", c.webapp);
        c.eventLog = str(j, "eventLog", c.eventLog);
        c.defaultSource = str(j, "defaultSource", c.defaultSource);
        if (j.get("keepAnomalous") instanceof Boolean) c.keepAnomalous = (Boolean) j.get("keepAnomalous");
        if (j.get("listeners") instanceof Map)
            for (Map.Entry<String, Object> e : ((Map<String, Object>) j.get("listeners")).entrySet())
                c.listeners.put(e.getKey(), String.valueOf(e.getValue()));
        for (Object o : list(j, "endpoints")) {
            Map<String, Object> m = (Map<String, Object>) o;
            Endpoint e = new Endpoint();
            e.actor = str(m, "actor", "");
            e.host = str(m, "host", "");
            e.path = str(m, "path", "/");
            e.methods = strings(m, "methods");
            e.contentTypes = strings(m, "contentTypes");
            e.requiredHeaders = strings(m, "requiredHeaders");
            e.notification = Boolean.TRUE.equals(m.get("notification"));
            c.endpoints.add(e);
        }
        for (Object o : list(j, "labels")) {
            Map<String, Object> m = (Map<String, Object>) o;
            LabelRule r = new LabelRule();
            r.label = str(m, "label", "");
            r.generic = str(m, "generic", "Request");
            r.path = (String) m.get("path");
            r.requiredParams = strings(m, "requiredParams");
            r.mandatoryParams = strings(m, "mandatoryParams");
            r.anyParams = strings(m, "anyParams");
            c.labels.add(r);
        }
        c.metadata = strings(j, "metadata");
        if (j.get("redact") instanceof List) c.redact = strings(j, "redact");
        if (j.get("redirectFields") instanceof List) c.redirectFields = strings(j, "redirectFields");
        if (j.get("exportAll") instanceof Boolean) c.exportAll = (Boolean) j.get("exportAll");
        c.presentedTokens = PresentedToken.load(j.get("presentedTokens"));
        Path dir = file.toAbsolutePath().getParent();
        for (String p : strings(j, "samlSignerCertificates")) {
            try (java.io.InputStream in = Files.newInputStream(dir.resolve(p))) {
                c.samlSignerCertificates.add((java.security.cert.X509Certificate)
                        java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(in));
            } catch (java.security.cert.CertificateException ex) {
                throw new java.io.IOException("not an X.509 certificate: " + p, ex);
            }
        }
        for (String p : strings(j, "samlDecryptionKeys")) {
            try {
                String pem = new String(Files.readAllBytes(dir.resolve(p)), java.nio.charset.StandardCharsets.US_ASCII);
                byte[] der = java.util.Base64.getMimeDecoder().decode(pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", ""));
                c.samlDecryptionKeys.add(java.security.KeyFactory.getInstance("RSA")
                        .generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(der)));
            } catch (Exception ex) {
                throw new java.io.IOException("not a PKCS#8 PEM RSA private key: " + p, ex);
            }
        }
        if (j.get("http2") instanceof Boolean) c.http2 = (Boolean) j.get("http2");
        if (j.get("upstreams") instanceof Map)
            for (Map.Entry<String, Object> e : ((Map<String, Object>) j.get("upstreams")).entrySet())
                c.upstreams.put(e.getKey(), String.valueOf(e.getValue()));
        if (j.get("tls") instanceof Map) {
            Map<String, Object> t = (Map<String, Object>) j.get("tls");
            c.tlsKeystore = str(t, "keystore", "");
            c.tlsTrust = str(t, "trust", "");
        }
        return c;
    }

    private static String str(Map<String, Object> m, String k, String d) {
        Object v = m.get(k);
        return v == null ? d : String.valueOf(v);
    }

    @SuppressWarnings("unchecked")
    private static List<Object> list(Map<String, Object> m, String k) {
        Object v = m.get(k);
        return v instanceof List ? (List<Object>) v : new ArrayList<>();
    }

    private static List<String> strings(Map<String, Object> m, String k) {
        List<String> l = new ArrayList<>();
        for (Object o : list(m, k)) l.add(String.valueOf(o));
        return l;
    }

    /** The actor exposing a host, if the host appears in the Endpoint List. */
    public String actorOfHost(String host) {
        for (Endpoint e : endpoints) if (e.host.equalsIgnoreCase(host)) return e.actor;
        return null;
    }
}
