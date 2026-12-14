package eu.fbk.msclogger;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Phases 1 and 2 of the approach: interception and extraction, then classification and enrichment.
 * Phase 3 (rendering) is done by the MSC Drawer web app, which receives the enriched events from a {@link Sink}.
 */
public final class Pipeline {

    /** Receives enriched events, e.g. to send them to the web app or to append them to a log. */
    public interface Sink { void accept(Event e); }

    private static final String[] STATIC_SUFFIXES = {".css", ".js", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
            ".ico", ".woff", ".woff2", ".ttf", ".eot"};

    private final Config cfg;
    private final List<Sink> sinks = new ArrayList<>();

    public Pipeline(Config cfg) { this.cfg = cfg; }

    public Pipeline addSink(Sink s) { sinks.add(s); return this; }

    /** Which events of an exchange to emit: capture back-ends emit the request event as soon as the request is
     *  seen and the response event when the response arrives, so that the MSC follows the real order. */
    public enum Emit { REQUEST, RESPONSE, BOTH }

    /** Processes one intercepted exchange and returns (and emits) its request and response events. */
    public List<Event> process(HttpExchange x) { return process(x, Emit.BOTH); }

    public synchronized List<Event> process(HttpExchange x, Emit emit) {
        List<Event> out = new ArrayList<>();
        // ---- Phase 1: interception and extraction ----------------------------------------------------------
        String lowerPath = x.path.toLowerCase(Locale.ROOT);
        for (String s : STATIC_SUFFIXES) if (lowerPath.endsWith(s)) return out;      // static resources
        String dstActor = cfg.actorOfHost(x.host);
        if (dstActor == null) return out;                                           // not part of the deployment
        String srcActor = cfg.listeners.getOrDefault(x.listener, cfg.defaultSource);
        noteIssuedTokens(x);
        Config.Endpoint ep = null;
        for (Config.Endpoint e : cfg.endpoints) if (e.matches(x.host, x.path)) { ep = e; break; }
        List<String> anomalies = new ArrayList<>();
        if (ep == null) anomalies.add("endpoint not in the Endpoint List: " + x.host + x.path);

        // ---- Phase 2, step 1: relevance filtering ----------------------------------------------------------
        if (ep != null) {
            if (!ep.methods.isEmpty() && !ep.methods.contains(x.method))
                anomalies.add("unexpected method " + x.method + " (expected " + ep.methods + ")");
            String ct = x.requestContentType();
            if (!ep.contentTypes.isEmpty() && !ep.contentTypes.contains(ct))
                anomalies.add("unexpected content type '" + ct + "' (expected " + ep.contentTypes + ")");
            for (String h : ep.requiredHeaders)
                if (HttpExchange.header(x.requestHeaders, h) == null) anomalies.add("missing header " + h);
        }
        if (!anomalies.isEmpty() && !cfg.keepAnomalous) return out;

        // ---- Phase 2, steps 2-3: semantic labeling and structural enrichment ----------------------------------
        Event req = new Event();
        req.exchange = x.exchangeId;
        req.src = srcActor;
        req.dst = dstActor;
        req.timestamp = x.timestamp;
        req.status = "sent";
        req.httpSummary = x.method + " " + x.path;
        for (String[] h : x.requestHeaders) req.headers.add(h);
        req.body = x.requestBody;
        addParams(req, HttpExchange.parseForm(x.query), "query");
        addRedirect(req, x.query);
        String rct = x.requestContentType();
        if (rct.equals("application/x-www-form-urlencoded")) addParams(req, HttpExchange.parseForm(x.requestBody), "body");
        else if (rct.contains("json")) addJson(req, x.requestBody, "json");
        else if (rct.contains("xml")) addSoap(req, x.requestBody);
        addHeaderMetadata(req, x.requestHeaders);
        if (cfg.metadata.contains("authenticated_client")) addAuthenticatedClient(req, x.requestHeaders);
        List<String> presented = new ArrayList<>();
        if (cfg.presentedTokens != null && (cfg.presentedTokens.actors.isEmpty() || cfg.presentedTokens.actors.contains(dstActor))) {
            // the presentation of a token to the party that consumes it: its claims and header fields, never its value
            Map<String, String[]> pt = cfg.presentedTokens.extract(x.requestHeaders, HttpExchange.parseForm(x.query),
                    rct.equals("application/x-www-form-urlencoded") ? HttpExchange.parseForm(x.requestBody) : new java.util.LinkedHashMap<>(),
                    cfg.presentedTokens.jsonValues(x.requestBody),
                    x.timestamp > 0 ? x.timestamp : System.currentTimeMillis(), presented);
            req.metadata.putAll(pt);
            // a token whose header and claims do not tell its kind: the role it had when it was issued, if the
            // capture holds the token response that issued it (RFC 6749, Section 5.1)
            if (!presented.isEmpty() && pt.get("presented_token.kind") != null && "none".equals(pt.get("presented_token.kind_source")[0])) {
                String role = issuedRole(presented.get(0));
                if (role != null) {
                    String loc = pt.get("presented_token.kind")[1];
                    req.metadata.put("presented_token.kind", new String[]{role, loc});
                    req.metadata.put("presented_token.kind_source", new String[]{"issuance", loc});
                }
            }
            if (!presented.isEmpty()) req.metadata.put("presented_token", new String[]{tag(presented.get(0)), pt.get("presented_token.via")[0]});
        }
        req.genericLabel = req.metadata.containsKey("error") ? "Error" : (ep != null && ep.notification ? "Notification" : "Request");
        finish(req, x.path, anomalies, ep != null);
        out.add(req);

        if (x.status != 0) {
            Event res = new Event();
            res.inResponseTo = x.exchangeId;
            res.src = dstActor;
            res.dst = srcActor;
            res.timestamp = x.timestamp;
            res.status = "received";
            String loc = HttpExchange.header(x.responseHeaders, "Location");
            res.httpSummary = x.status + (loc != null ? " -> " + loc.split("\\?")[0] : "");
            for (String[] h : x.responseHeaders) res.headers.add(h);
            res.body = x.responseBody;
            if (loc != null) {
                int q = loc.indexOf('?');
                int f = loc.indexOf('#');
                if (q >= 0) addParams(res, HttpExchange.parseForm(loc.substring(q + 1, f > q ? f : loc.length())), "location query");
                if (f >= 0) addParams(res, HttpExchange.parseForm(loc.substring(f + 1)), "location fragment");
            }
            String sct = x.responseContentType();
            if (sct.contains("json")) addJson(res, x.responseBody, "json body");
            else if (sct.contains("xml")) addSoap(res, x.responseBody);
            else if (sct.contains("html")) addParams(res, Saml.formFields(x.responseBody), "html form");
            addHeaderMetadata(res, x.responseHeaders);
            res.genericLabel = (x.status >= 400 || res.metadata.containsKey("error")) ? "Error" : "Response";
            // the response to a malformed request on a known endpoint is a regular response; only the responses
            // of unknown endpoints are unclassified
            finish(res, x.path, ep == null ? anomalies : new ArrayList<>(), ep != null);
            out.add(res);
        }
        for (Event e : out) redact(e);
        for (String secret : presented) {            // a presented token never reaches a sink, whatever "redact" says
            if (secret.length() < 8) continue;
            String t = tag(secret), enc = urlEncode(secret);
            for (String[] h : req.headers) h[1] = h[1].replace(secret, t).replace(enc, t);
            for (String[] pm : req.payload) if (pm[2].equals(secret)) pm[2] = t;
            for (String[] md : req.metadata.values()) if (md[0].equals(secret)) md[0] = t;
            if (req.body != null) req.body = req.body.replace(secret, t).replace(enc, t);
        }
        List<Event> emitted = new ArrayList<>();
        for (Event e : out)
            if (emit == Emit.BOTH || (emit == Emit.REQUEST) == e.status.equals("sent")) emitted.add(e);
        for (Event e : emitted) for (Sink s : sinks) s.accept(e);
        return emitted;
    }

    /**
     * Applies the protocol-specific label refinement and records the anomalies. A message to a known endpoint that
     * fails relevance filtering keeps its label and is marked as malformed (anomalous, with the reasons), so that the
     * checker can still recognise the transition; a message to an endpoint that is not in the Endpoint List is
     * labeled Unclassified.
     */
    private void finish(Event e, String path, List<String> anomalies, boolean knownEndpoint) {
        e.label = e.genericLabel;
        for (Config.LabelRule r : cfg.labels) {
            if (!r.generic.equals(e.genericLabel)) continue;
            if (r.path != null && !(r.path.endsWith("*") ? path.startsWith(r.path.substring(0, r.path.length() - 1)) : r.path.equals(path))) continue;
            if (!e.metadata.keySet().containsAll(r.requiredParams)) continue;
            if (!r.anyParams.isEmpty() && r.anyParams.stream().noneMatch(e.metadata::containsKey)) continue;
            e.label = r.label;
            for (String m : r.mandatoryParams)          // a missing field marks the message as malformed, keeping its label
                if (!e.metadata.containsKey(m)) { e.anomalous = true; e.anomalies.add("missing parameter " + m); }
            break;
        }
        if (!anomalies.isEmpty()) {
            e.anomalous = true;
            e.anomalies.addAll(anomalies);
            if (!knownEndpoint) e.label = "Unclassified";
        }
    }

    // ---- the role of a token at issuance (RFC 6749, Section 5.1) ----------------------------------------------

    private static final int ISSUED_MAX = 4096;
    private static final String AMBIGUOUS = "ambiguous";
    // tag of a token value -> the parameter of the token response that carried it ("access" or "refresh"); the
    // values themselves are not kept. Bounded: the oldest entries are dropped.
    private final Map<String, String> issued = new java.util.LinkedHashMap<String, String>(256, 0.75f, false) {
        @Override protected boolean removeEldestEntry(Map.Entry<String, String> eldest) { return size() > ISSUED_MAX; }
    };

    /**
     * Records the role of the tokens issued by a successful token response: RFC 6749, Section 5.1, defines the
     * parameters of the response, "access_token" ("The access token issued by the authorization server") and
     * "refresh_token" ("The refresh token, which can be used to obtain new access tokens"), carried in a JSON body.
     * A 2xx response of an actor of the deployment whose JSON body has a string "access_token" is taken as such a
     * response; the string values of its "access_token" and "refresh_token" members are remembered, by tag, as
     * "access" and "refresh". A value seen in both roles is ambiguous and decides nothing.
     */
    @SuppressWarnings("unchecked")
    private void noteIssuedTokens(HttpExchange x) {
        if (x.status < 200 || x.status > 299 || x.responseBody == null || !x.responseContentType().contains("json")) return;
        Object o;
        try { o = Json.parse(x.responseBody); }
        catch (RuntimeException notJson) { return; }
        if (!(o instanceof Map)) return;
        Map<String, Object> body = (Map<String, Object>) o;
        if (!(body.get("access_token") instanceof String) || ((String) body.get("access_token")).isEmpty()) return;
        noteIssued((String) body.get("access_token"), "access");
        if (body.get("refresh_token") instanceof String && !((String) body.get("refresh_token")).isEmpty())
            noteIssued((String) body.get("refresh_token"), "refresh");
    }

    private void noteIssued(String value, String role) {
        String t = tag(value), before = issued.get(t);
        issued.put(t, before == null || before.equals(role) ? role : AMBIGUOUS);
    }

    /**
     * The role a presented token had when it was issued: "access" or "refresh" if a token response seen earlier by
     * this pipeline (the same capture) carried the same value as "access_token" or "refresh_token"; null if no
     * response carried it, or if it was carried in both roles. Used only for a token whose header and claims do
     * not tell its kind (RFC 9068, Section 4, typ; token_use; the typ claim): those fields, when present, decide.
     */
    String issuedRole(String token) {
        String role = issued.get(tag(token));
        return role == null || role.equals(AMBIGUOUS) ? null : role;
    }

    // key of the HMAC that pseudonymizes secrets: random, kept in memory for the lifetime of this pipeline, and never
    // written, so that tags cannot be recomputed offline from guessed values or linked across captures
    private final byte[] tagKey = new byte[32];
    { new java.security.SecureRandom().nextBytes(tagKey); }

    /** Tag that replaces a secret value: HMAC-SHA256 under the key of this pipeline; equal values in the same
     *  capture give equal tags, so constraints across messages still hold. */
    String tag(String value) {
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(tagKey, "HmacSHA256"));
            byte[] d = mac.doFinal(value.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder s = new StringBuilder("redacted:");
            for (int i = 0; i < 8; i++) s.append(String.format("%02x", d[i]));
            return s.toString();
        } catch (java.security.GeneralSecurityException ex) { throw new IllegalStateException(ex); }
    }

    /** Replaces the values of the configured secret parameters in the metadata, the parameters, the body, and the
     *  headers of the event, before the event reaches any sink. */
    private void redact(Event e) {
        if (cfg.redact.isEmpty()) return;
        java.util.Map<String, String> secrets = new java.util.LinkedHashMap<>();
        for (String[] p : e.payload) if (cfg.redact.contains(p[1]) && !p[2].isEmpty()) secrets.put(p[2], tag(p[2]));
        for (Map.Entry<String, String[]> m : e.metadata.entrySet())
            if (cfg.redact.contains(m.getKey()) && !m.getValue()[0].isEmpty()) secrets.put(m.getValue()[0], tag(m.getValue()[0]));
        if (secrets.isEmpty()) return;
        for (String[] p : e.payload) if (cfg.redact.contains(p[1])) p[2] = secrets.getOrDefault(p[2], p[2]);
        for (Map.Entry<String, String[]> m : e.metadata.entrySet())
            if (cfg.redact.contains(m.getKey())) m.getValue()[0] = secrets.getOrDefault(m.getValue()[0], m.getValue()[0]);
        String body = e.body == null ? "" : e.body;
        for (String name : cfg.redact)               // name=value pairs of form bodies and query strings
            for (Map.Entry<String, String> s : secrets.entrySet()) {
                String enc = urlEncode(s.getKey());
                body = body.replace(name + "=" + enc + "&", name + "=" + s.getValue() + "&");
                if (body.endsWith(name + "=" + enc)) body = body.substring(0, body.length() - enc.length()) + s.getValue();
            }
        for (Map.Entry<String, String> s : secrets.entrySet()) {
            if (s.getKey().length() < 8) continue;   // short values are replaced only as name=value pairs above
            String enc = urlEncode(s.getKey());
            body = body.replace(s.getKey(), s.getValue()).replace(enc, s.getValue());
            String html = s.getKey().replace("+", "&#43;").replace("/", "&#47;");   // value of a hidden HTML form field
            body = body.replace(html, s.getValue()).replace(html.replace("=", "&#61;"), s.getValue())
                    .replace(s.getKey().replace("+", "&#43;"), s.getValue()).replace(s.getKey().replace("+", "&#43;").replace("=", "&#61;"), s.getValue());
            for (String[] h : e.headers) h[1] = h[1].replace(s.getKey(), s.getValue()).replace(enc, s.getValue());
            // a secret inside the value of another recorded field, e.g. the authorization code in the URL of Location
            for (Map.Entry<String, String[]> m : e.metadata.entrySet())
                if (!cfg.redact.contains(m.getKey()) && m.getValue()[0] != null)
                    m.getValue()[0] = m.getValue()[0].replace(s.getKey(), s.getValue()).replace(enc, s.getValue());
        }
        e.body = body;
    }

    private static String urlEncode(String s) {
        try { return java.net.URLEncoder.encode(s, "UTF-8"); } catch (java.io.UnsupportedEncodingException ex) { return s; }
    }

    private void addParams(Event e, Map<String, String> params, String location) {
        for (Map.Entry<String, String> p : params.entrySet()) {
            e.payload.add(new String[]{location, p.getKey(), p.getValue()});
            if (cfg.metadata.contains(p.getKey())) e.metadata.put(p.getKey(), new String[]{p.getValue(), location});
            if (p.getKey().equals("code_verifier") && cfg.metadata.contains("code_verifier")) addVerifierS256(e, p.getValue(), location);
            if (p.getKey().equals("client_assertion") && cfg.metadata.contains("client_assertion")) addJti(e, "client_assertion", p.getValue(), location);
            // an ID Token in the front channel (implicit and hybrid flows: fragment or form_post) is decoded as in a token response
            if (p.getKey().equals("id_token") && cfg.metadata.contains("id_token")) addIdTokenClaims(e, p.getValue());
            // SAML: the fields of the decoded message; a Response in the query is handled by addRedirect (detached signature)
            if (Saml.isSamlParameter(p.getKey()) && !(location.equals("query") && p.getKey().equals("SAMLResponse")))
                for (Map.Entry<String, String> f : Saml.validity(Saml.fields(p.getValue(), location.endsWith("query"), null, cfg.samlDecryptionKeys), now(e)).entrySet()) {
                    e.payload.add(new String[]{location + " " + p.getKey(), f.getKey(), f.getValue()});
                    // the signature analysis is derived by the Logger and carries no secret: always recorded
                    if (cfg.metadata.contains(f.getKey()) || Saml.SIGNATURE_FIELDS.contains(f.getKey()))
                        e.metadata.put(f.getKey(), new String[]{f.getValue(), location + " " + p.getKey()});
                }
            if (Saml.isWsFedParameter(p.getKey()))      // WS-Federation: the fields of the embedded SAML token (same analysis)
                for (Map.Entry<String, String> f : Saml.wsFedFields(p.getValue()).entrySet()) {
                    e.payload.add(new String[]{location + " " + p.getKey(), f.getKey(), f.getValue()});
                    if (cfg.metadata.contains(f.getKey()) || Saml.SIGNATURE_FIELDS.contains(f.getKey()))
                        e.metadata.put(f.getKey(), new String[]{f.getValue(), location + " " + p.getKey()});
                }
        }
    }

    /**
     * A SAML message in the query string (HTTP-Redirect binding, SAML Bindings Section 3.4.4.1). A Response is decoded
     * with the fields of its detached signature, verified over the query as sent (Saml.redirectResponseFields). The
     * Signature parameter is the signature value of the message: like a secret, it is kept only as a tag.
     */
    private void addRedirect(Event e, String query) {
        Map<String, String> params = HttpExchange.parseForm(query);
        if (params.containsKey("SAMLResponse"))
            for (Map.Entry<String, String> f : Saml.validity(Saml.redirectResponseFields(query, cfg.samlSignerCertificates), now(e)).entrySet()) {
                e.payload.add(new String[]{"query SAMLResponse", f.getKey(), f.getValue()});
                if (cfg.metadata.contains(f.getKey()) || Saml.SIGNATURE_FIELDS.contains(f.getKey()))
                    e.metadata.put(f.getKey(), new String[]{f.getValue(), "query SAMLResponse"});
            }
        if (params.containsKey("Signature") && (params.containsKey("SAMLRequest") || params.containsKey("SAMLResponse"))) {
            for (String[] p : e.payload) if (p[0].equals("query") && p[1].equals("Signature")) p[2] = tag(p[2]);
            if (e.metadata.containsKey("Signature")) e.metadata.get("Signature")[0] = tag(e.metadata.get("Signature")[0]);
        }
    }

    @SuppressWarnings("unchecked")
    /** The time at which the message of the event was captured (0 if unknown), for the validity of what it carries. */
    private static long now(Event e) {
        return e.timestamp;
    }

    /**
     * Records, as the field "<name>.jti", the tag of the jti of a JWT sent as a client_assertion (OIDC Core, Section
     * 9, private_key_jwt: "These tokens MUST only be used once"), read before the assertion is redacted. Equal jti
     * values give equal tags in a capture. Absent if the value is not a JWT or has no jti.
     */
    @SuppressWarnings("unchecked")
    private void addJti(Event e, String name, String jwt, String location) {
        try {
            String[] parts = jwt.split("\\.");
            if (parts.length != 3) return;
            Object claims = Json.parse(new String(java.util.Base64.getUrlDecoder().decode(parts[1]), java.nio.charset.StandardCharsets.UTF_8));
            Object jti = claims instanceof Map ? ((Map<String, Object>) claims).get("jti") : null;
            if (jti != null && !String.valueOf(jti).isEmpty()) e.metadata.put(name + ".jti", new String[]{tag(String.valueOf(jti)), location + " " + name});
        } catch (RuntimeException ignored) {
            // not a decodable JWT: nothing is recorded
        }
    }

    /** A SAML message carried in a SOAP body (HTTP-Artifact back channel): see Saml.soapFields. */
    private void addSoap(Event e, String body) {
        for (Map.Entry<String, String> f : Saml.validity(Saml.soapFields(body), now(e)).entrySet()) {
            e.payload.add(new String[]{"soap body", f.getKey(), f.getValue()});
            if (cfg.metadata.contains(f.getKey()) || Saml.SIGNATURE_FIELDS.contains(f.getKey()))
                e.metadata.put(f.getKey(), new String[]{f.getValue(), "soap body"});
        }
    }

    private void addJson(Event e, String body, String location) {
        try {
            Object o = Json.parse(body);
            if (!(o instanceof Map)) return;
            for (Map.Entry<String, Object> p : ((Map<String, Object>) o).entrySet()) {
                Object v = p.getValue();
                String s = v instanceof Double && ((Double) v) == Math.rint((Double) v) ? String.valueOf(((Double) v).longValue()) : String.valueOf(v);
                e.payload.add(new String[]{location, p.getKey(), s});
                if (cfg.metadata.contains(p.getKey())) e.metadata.put(p.getKey(), new String[]{s, location});
                if (p.getKey().equals("id_token") && cfg.metadata.contains("id_token")) addIdTokenClaims(e, s);
                // v3: a redirect that a single-page app performs with the URL returned by the AS in a JSON field
                // (configured in "redirectFields"): recorded as the Location of the response, with its parameters
                if (location.equals("json body") && cfg.redirectFields.contains(p.getKey()) && s.startsWith("http") && !e.metadata.containsKey("Location")) {
                    e.metadata.put("Location", new String[]{s, location + " " + p.getKey()});
                    int q = s.indexOf('?'), f = s.indexOf('#');
                    if (q >= 0) addParams(e, HttpExchange.parseForm(s.substring(q + 1, f > q ? f : s.length())), "location query");
                    if (f >= 0) addParams(e, HttpExchange.parseForm(s.substring(f + 1)), "location fragment");
                }
            }
        } catch (RuntimeException ignored) {
            // not JSON after all: keep the raw body only
        }
    }

    /**
     * Decodes the payload of an ID Token (a JWT: header.payload.signature, base64url) and records its claims nonce,
     * iss, aud, sub, exp, iat, email, email_verified and preferred_username as the fields "id_token.<claim>", so that a model can relate them to other messages
     * (OIDC Core, Section 3.1.3.7). An audience with one value is recorded as that value, one with several values as
     * the values joined by commas. The derived field "id_token.expired" is "true" if exp is not later than the time
     * of capture. The signature is not verified. The fields are taken before the redaction of the token, and are
     * absent if the value is not a JWT or lacks the claim.
     */
    @SuppressWarnings("unchecked")
    private void addIdTokenClaims(Event e, String jwt) {
        try {
            String[] parts = jwt.split("\\.");
            if (parts.length != 3) return;
            Object claims = Json.parse(new String(java.util.Base64.getUrlDecoder().decode(parts[1]), java.nio.charset.StandardCharsets.UTF_8));
            if (!(claims instanceof Map)) return;
            Map<String, Object> c = (Map<String, Object>) claims;
            for (String name : new String[]{"nonce", "iss", "aud", "sub", "exp", "iat", "email", "email_verified", "preferred_username"}) {
                Object v = c.get(name);
                if (v == null) continue;
                String s;
                if (v instanceof List) {
                    StringBuilder b = new StringBuilder();
                    for (Object x : (List<Object>) v) b.append(b.length() == 0 ? "" : ",").append(x);
                    s = b.toString();
                } else if (v instanceof Double && ((Double) v) == Math.rint((Double) v)) s = String.valueOf(((Double) v).longValue());
                else s = String.valueOf(v);
                e.metadata.put("id_token." + name, new String[]{s, "id token"});
            }
            if (c.get("exp") instanceof Double) {
                long now = e.timestamp > 0 ? e.timestamp : System.currentTimeMillis();
                boolean expired = ((Double) c.get("exp")) * 1000 <= now;
                e.metadata.put("id_token.expired", new String[]{String.valueOf(expired), "id token"});
            }
        } catch (RuntimeException ignored) {
            // not a decodable JWT: no claim is recorded
        }
    }

    /**
     * Records, as the field "code_verifier.s256", the S256 transformation of a PKCE code_verifier,
     * BASE64URL(SHA256(code_verifier)) without padding (RFC 7636, Section 4.2), computed before the verifier is
     * redacted, so that a model can compare it with the code_challenge of the authorization request.
     */
    private void addVerifierS256(Event e, String verifier, String location) {
        try {
            byte[] h = java.security.MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            e.metadata.put("code_verifier.s256", new String[]{java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(h), location});
            // v3: whether the verifier has the syntax of RFC 7636, Section 4.1 (43-128 characters of [A-Za-z0-9-._~]),
            // recorded before the verifier is redacted
            e.metadata.put("code_verifier.syntax", new String[]{verifier.matches("[A-Za-z0-9._~-]{43,128}") ? "valid" : "invalid", location});
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    /**
     * Records, as the field "authenticated_client" of a request to the token endpoint (a request with grant_type),
     * the client that authenticates the request, never its secret: the user name of the HTTP Basic credentials
     * (RFC 6749, Section 2.3.1: the client identifier, form-urlencoded, before the first colon), otherwise the
     * client_id sent in the body together with a client_secret (same section), otherwise the sub of a JWT
     * client_assertion (RFC 7523, Section 3: for client authentication, the subject is the client_id). The field is
     * absent if the request carries none of them (a public client). Unlike "client_id", which is what the body says,
     * it is recorded also when the body names a client: the two can differ. Recorded only if the configuration lists
     * "authenticated_client" in "metadata".
     */
    @SuppressWarnings("unchecked")
    private void addAuthenticatedClient(Event e, List<String[]> headers) {
        String grant = null, bodyId = null, assertion = null;
        boolean bodySecret = false;
        for (String[] p : e.payload) {
            if (!p[0].equals("body")) continue;
            if (p[1].equals("grant_type")) grant = p[2];
            else if (p[1].equals("client_id")) bodyId = p[2];
            else if (p[1].equals("client_secret")) bodySecret = true;
            else if (p[1].equals("client_assertion")) assertion = p[2];
        }
        if (grant == null) return;
        for (String[] h : headers) {
            if (!h[0].equalsIgnoreCase("Authorization") || !h[1].regionMatches(true, 0, "Basic ", 0, 6)) continue;
            try {
                String u = new String(java.util.Base64.getDecoder().decode(h[1].substring(6).trim()), java.nio.charset.StandardCharsets.UTF_8);
                int c = u.indexOf(':');
                if (c > 0) {
                    e.metadata.put("authenticated_client", new String[]{java.net.URLDecoder.decode(u.substring(0, c), "UTF-8"), "header basic"});
                    return;
                }
            } catch (Exception ignored) { }
        }
        if (bodySecret && bodyId != null && !bodyId.isEmpty()) {
            e.metadata.put("authenticated_client", new String[]{bodyId, "body"});
            return;
        }
        if (assertion != null) {
            try {
                String[] parts = assertion.split("\\.");
                Object claims = parts.length == 3 ? Json.parse(new String(java.util.Base64.getUrlDecoder().decode(parts[1]), java.nio.charset.StandardCharsets.UTF_8)) : null;
                Object sub = claims instanceof Map ? ((Map<String, Object>) claims).get("sub") : null;
                if (sub instanceof String && !((String) sub).isEmpty()) e.metadata.put("authenticated_client", new String[]{(String) sub, "client_assertion"});
            } catch (RuntimeException ignored) { }
        }
    }

    private void addHeaderMetadata(Event e, List<String[]> headers) {
        for (String[] h : headers)
            for (String m : cfg.metadata)
                if (m.equalsIgnoreCase(h[0])) {
                    String v = m.equalsIgnoreCase("Authorization") ? h[1].split(" ")[0] + " ..." : h[1];  // do not keep credentials
                    e.metadata.put(m, new String[]{v, "header"});
                    // v3: the client that authenticates with HTTP Basic (RFC 6749, Section 2.3.1), the user name
                    // only; the secret is never kept
                    if (m.equalsIgnoreCase("Authorization") && h[1].startsWith("Basic ") && cfg.metadata.contains("client_id")
                            && !e.metadata.containsKey("client_id")) {
                        try {
                            String u = new String(java.util.Base64.getDecoder().decode(h[1].substring(6).trim()), java.nio.charset.StandardCharsets.UTF_8);
                            int c = u.indexOf(':');
                            if (c > 0) e.metadata.put("client_id", new String[]{java.net.URLDecoder.decode(u.substring(0, c), "UTF-8"), "header basic"});
                        } catch (Exception ignored) { }
                    }
                }
    }
}
