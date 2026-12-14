package eu.fbk.msclogger;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The presentation of a token to the party that consumes it (RFC 6750, Section 2; OIDC Core, Section 3.1.3.7;
 * RFC 9068, Section 4): a request that carries a token as "Authorization: Bearer", in a configured cookie or header,
 * or in a configured query or form parameter. The Logger records, as the fields "presented_token.*", how the token
 * is carried, whether it is a JWT, the header fields alg, typ and kid, the claims iss, aud, azp, client_id, exp, iat,
 * nbf, scope, typ and token_use, the kind of the token (access, refresh, id, logout or other) with the source that
 * decided it, the presence of sub, nonce and jti, whether the token is within its validity at the
 * time of capture, and, if the configuration gives the keys of the issuer (JWKS), whether the signature verifies
 * under them. The token itself is never recorded: only an HMAC tag (see {@link Pipeline#tag}) that equals the tag of
 * the same token in another message of the capture.
 *
 * Configuration ("presentedTokens", absent = nothing is recorded):
 *   "bearer": true                  the token of "Authorization: Bearer"
 *   "cookies": ["JWT"]              cookies that carry a token
 *   "headers": ["X-Id-Token"]       other request headers that carry a token (the whole value)
 *   "params": ["access_token"]      query or form parameters that carry a token (RFC 6750, Sections 2.2 and 2.3)
 *   "json": ["token", "data.at"]    fields of a JSON request body whose string value is the token (a dotted path for
 *                                   nested fields); the body is parsed only if this list is not empty
 *   "actors": ["Client"]            only requests sent to these actors (empty = to any actor)
 *   "jwks": ["file-or-http-url"]    JWK Sets with the keys trusted for the signature (file path, or URL fetched
 *                                   directly by the Logger and fetched again, at most every 30 s, for an unknown kid)
 */
public final class PresentedToken {

    public boolean bearer;
    public final List<String> cookies = new ArrayList<>(), headers = new ArrayList<>(), params = new ArrayList<>(),
            actors = new ArrayList<>(), jwks = new ArrayList<>(), json = new ArrayList<>();

    private List<Map<String, Object>> keys;      // the JWKs of all the sources, loaded at the first use
    private long loadedAt;

    /** Fields of the tokens presented in a request (at most one token: the first found, in the order bearer, headers,
     *  cookies, parameters, JSON fields; the number of the others is recorded). The raw values are added to {@code secrets}. */
    public Map<String, String[]> extract(List<String[]> requestHeaders, Map<String, String> query, Map<String, String> form,
                                         long now, List<String> secrets) {
        return extract(requestHeaders, query, form, Map.of(), now, secrets);
    }

    /** As above, with the string values of the configured JSON fields of the request body ({@link #jsonValues}). */
    public Map<String, String[]> extract(List<String[]> requestHeaders, Map<String, String> query, Map<String, String> form,
                                         Map<String, String> jsonValues, long now, List<String> secrets) {
        List<String[]> found = new ArrayList<>();   // {via, token}
        for (String[] h : requestHeaders) {
            if (bearer && h[0].equalsIgnoreCase("Authorization") && h[1].regionMatches(true, 0, "Bearer ", 0, 7))
                found.add(new String[]{"bearer", h[1].substring(7).trim()});
        }
        for (String name : headers)
            for (String[] h : requestHeaders)
                if (h[0].equalsIgnoreCase(name) && !h[1].trim().isEmpty()) found.add(new String[]{"header:" + name, h[1].trim()});
        for (String[] h : requestHeaders) {
            if (!h[0].equalsIgnoreCase("Cookie")) continue;
            for (String c : h[1].split(";")) {
                int eq = c.indexOf('=');
                if (eq < 0) continue;
                String n = c.substring(0, eq).trim(), v = c.substring(eq + 1).trim();
                if (cookies.contains(n) && !v.isEmpty()) found.add(new String[]{"cookie:" + n, v});
            }
        }
        for (String name : params) {
            if (query.get(name) != null && !query.get(name).isEmpty()) found.add(new String[]{"query:" + name, query.get(name)});
            if (form.get(name) != null && !form.get(name).isEmpty()) found.add(new String[]{"body:" + name, form.get(name)});
        }
        for (String path : json) {
            String v = jsonValues.get(path);
            if (v != null && !v.isEmpty()) found.add(new String[]{"json:" + path, v});
        }
        Map<String, String[]> out = new LinkedHashMap<>();
        if (found.isEmpty()) return out;
        for (String[] f : found) secrets.add(f[1]);
        String via = found.get(0)[0], token = found.get(0)[1];
        put(out, "via", via, via);
        if (found.size() > 1) put(out, "others", String.valueOf(found.size() - 1), via);
        describe(out, token, via, now);
        return out;
    }

    /**
     * The string values of the configured JSON fields ("json") of a request body, keyed by the configured path; a
     * body that is not JSON, or a field that is absent or not a string, yields no value. The body is parsed only if
     * "json" is configured.
     */
    @SuppressWarnings("unchecked")
    public Map<String, String> jsonValues(String body) {
        Map<String, String> out = new LinkedHashMap<>();
        if (json.isEmpty() || body == null || body.isEmpty()) return out;
        Object root;
        try { root = Json.parse(body); }
        catch (RuntimeException notJson) { return out; }   // not JSON: no field is read, nothing is recorded
        for (String path : json) {
            Object cur = root;
            for (String key : path.split("\\.", -1)) {
                if (!(cur instanceof Map)) { cur = null; break; }
                cur = ((Map<String, Object>) cur).get(key);
            }
            if (cur instanceof String) out.put(path, (String) cur);
        }
        return out;
    }

    /**
     * The kind of a presented token from the fields that distinguish them, so that a resource server can be checked to
     * accept only an access token (RFC 9068, Section 4: the "typ" header of a JWT access token is "at+jwt" or
     * "application/at+jwt"; RFC 6749, Section 1.5: a refresh token is "used to obtain a new access token", not
     * presented to a protected resource; RFC 8693, Section 3: token_use; OIDC Core logout tokens). "access" if the
     * header typ is at+jwt, or token_use / the typ claim name an access token; "refresh", "id" or "logout" for those;
     * "other" otherwise (an opaque token has no kind field, it is recorded elsewhere).
     *
     * Returns {kind, source}: the source is the field that decided the kind ("header typ", "claim token_use",
     * "claim typ"), or "none" if the token carries no field that tells its kind. In that case only, the Pipeline
     * looks at the role the token had when it was issued ({@link Pipeline#issuedRole}).
     */
    private static String[] kind(Object headerTyp, Object tokenUse, Object claimTyp) {
        String typ = headerTyp == null ? "" : text(headerTyp).toLowerCase();
        if (typ.equals("at+jwt") || typ.equals("application/at+jwt")) return new String[]{"access", "header typ"};
        String use = tokenUse == null ? "" : text(tokenUse).toLowerCase();
        if (use.equals("access_token") || use.equals("access") || use.equals("at+jwt")) return new String[]{"access", "claim token_use"};
        if (use.equals("refresh_token") || use.equals("refresh")) return new String[]{"refresh", "claim token_use"};
        if (use.equals("id_token") || use.equals("id")) return new String[]{"id", "claim token_use"};
        String ct = claimTyp == null ? "" : text(claimTyp).toLowerCase();
        if (ct.equals("bearer") || ct.equals("serializedaccesstoken") || ct.equals("access")) return new String[]{"access", "claim typ"};
        if (ct.equals("refresh")) return new String[]{"refresh", "claim typ"};
        if (ct.equals("id")) return new String[]{"id", "claim typ"};
        if (ct.contains("logout")) return new String[]{"logout", "claim typ"};
        return new String[]{"other", "none"};
    }

    private static void put(Map<String, String[]> out, String name, String value, String via) {
        out.put("presented_token." + name, new String[]{value, "presented token (" + via + ")"});
    }

    @SuppressWarnings("unchecked")
    private void describe(Map<String, String[]> out, String token, String via, long now) {
        String[] parts = token.split("\\.", -1);
        Map<String, Object> header = null, claims = null;
        if (parts.length == 3) {
            try {
                Object h = Json.parse(new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8));
                Object c = Json.parse(new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8));
                if (h instanceof Map && c instanceof Map) { header = (Map<String, Object>) h; claims = (Map<String, Object>) c; }
            } catch (RuntimeException notJwt) { /* opaque */ }
        }
        if (header == null) {
            // an opaque token, or an encrypted JWT (five parts), whose claims the Logger cannot read
            put(out, "format", parts.length == 5 ? "jwe" : "opaque", via);
            return;
        }
        put(out, "format", "jwt", via);
        for (String name : new String[]{"alg", "typ", "kid"})
            if (header.get(name) != null) put(out, name, text(header.get(name)), via);
        if (header.get("alg") == null) put(out, "alg", "", via);
        for (String name : new String[]{"iss", "aud", "azp", "client_id", "exp", "iat", "nbf", "scope", "token_use"})
            if (claims.get(name) != null) put(out, name, text(claims.get(name)), via);
        if (claims.get("typ") != null) put(out, "claim_typ", text(claims.get("typ")), via);   // e.g. Keycloak: Bearer, ID, Refresh
        String[] kind = kind(header.get("typ"), claims.get("token_use"), claims.get("typ"));
        put(out, "kind", kind[0], via);                // access / refresh / id / logout / other
        put(out, "kind_source", kind[1], via);         // the field that decided it; "none" for other
        for (String name : new String[]{"sub", "nonce", "jti"})                               // presence only
            if (claims.get(name) != null) put(out, name, "present", via);
        String time = "valid";
        if (!(claims.get("exp") instanceof Double)) time = "no-exp";
        else if (((Double) claims.get("exp")) * 1000 <= now) time = "expired";
        else if (claims.get("nbf") instanceof Double && ((Double) claims.get("nbf")) * 1000 > now) time = "not-yet-valid";
        put(out, "time", time, via);
        if (!jwks.isEmpty()) {
            String[] sig = verify(parts, header);
            put(out, "signature", sig[0], via);
            put(out, "signature_detail", sig[1], via);
        }
    }

    /** A claim as text: a list as its values joined by commas, an integral number without the fraction. */
    @SuppressWarnings("unchecked")
    private static String text(Object v) {
        if (v instanceof List) {
            StringBuilder b = new StringBuilder();
            for (Object x : (List<Object>) v) b.append(b.length() == 0 ? "" : ",").append(text(x));
            return b.toString();
        }
        if (v instanceof Double && ((Double) v) == Math.rint((Double) v)) return String.valueOf(((Double) v).longValue());
        return String.valueOf(v);
    }

    // ---- signature (RFC 7515, RFC 7518 Section 3) --------------------------------------------------------------

    /**
     * {status, detail}: "valid" if the signature verifies under a configured key (the one with the kid of the token,
     * or any key of the type of the algorithm if the token has no kid); "invalid" if the keys for it are known and
     * none verifies it; "untrusted-key" if the JWKS was read and holds no key for the token (no key with its kid, or
     * of the type of its algorithm; a key embedded in the token header, jwk, jku or x5c, is never used); "absent" for
     * an unsecured JWT (alg none or an empty signature); "unverifiable" if the Logger cannot decide: a symmetric (HS*)
     * or unsupported algorithm, or the JWKS cannot be read.
     */
    private synchronized String[] verify(String[] parts, Map<String, Object> header) {
        String alg = header.get("alg") == null ? "" : String.valueOf(header.get("alg"));
        if (alg.equalsIgnoreCase("none") || alg.isEmpty() || parts[2].isEmpty())
            return new String[]{"absent", "unsecured JWT (alg '" + alg + "'" + (parts[2].isEmpty() ? ", empty signature" : "") + ")"};
        String jca, kty;
        PSSParameterSpec pss = null;
        String bits = alg.length() == 5 ? alg.substring(2) : "";
        if (!bits.equals("256") && !bits.equals("384") && !bits.equals("512")) return new String[]{"unverifiable", "unsupported algorithm " + alg};
        if (alg.startsWith("RS")) { jca = "SHA" + bits + "withRSA"; kty = "RSA"; }
        else if (alg.startsWith("PS")) {
            jca = "RSASSA-PSS"; kty = "RSA";
            pss = new PSSParameterSpec("SHA-" + bits, "MGF1", new MGF1ParameterSpec("SHA-" + bits), Integer.parseInt(bits) / 8, 1);
        }
        else if (alg.startsWith("ES")) { jca = "SHA" + bits + "withECDSAinP1363Format"; kty = "EC"; }
        else if (alg.startsWith("HS")) return new String[]{"unverifiable", "symmetric algorithm " + alg + ": the key is a secret of the parties"};
        else return new String[]{"unverifiable", "unsupported algorithm " + alg};
        byte[] signed = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII), sig;
        try { sig = Base64.getUrlDecoder().decode(parts[2]); }
        catch (IllegalArgumentException e) { return new String[]{"invalid", "the signature is not base64url"}; }
        String kid = header.get("kid") == null ? null : String.valueOf(header.get("kid"));
        List<Map<String, Object>> candidates = candidates(kid, kty, false);
        if (candidates.isEmpty() && kid != null) candidates = candidates(kid, kty, true);   // key rotation: read the sources again
        if (keys == null) return new String[]{"unverifiable", "the JWKS could not be read"};
        if (candidates.isEmpty())   // the JWKS was read and has no key for this token: it is not signed by a trusted key
            return new String[]{"untrusted-key", kid != null ? "no " + kty + " key with kid '" + kid + "' in the JWKS" : "no " + kty + " key in the JWKS"};
        for (Map<String, Object> jwk : candidates) {
            try {
                Signature s = Signature.getInstance(jca);
                if (pss != null) s.setParameter(pss);
                s.initVerify(publicKey(jwk));
                s.update(signed);
                if (s.verify(sig)) return new String[]{"valid", alg + " under the JWKS key" + (jwk.get("kid") != null ? " '" + jwk.get("kid") + "'" : "")};
            } catch (Exception e) { /* a key that cannot verify this signature: try the next one */ }
        }
        return new String[]{"invalid", alg + " does not verify under " + candidates.size() + " JWKS key(s)" + (kid != null ? " with kid '" + kid + "'" : "")};
    }

    private List<Map<String, Object>> candidates(String kid, String kty, boolean reload) {
        long now = System.currentTimeMillis();
        if (keys == null || (reload && now - loadedAt > 30_000)) load();
        List<Map<String, Object>> out = new ArrayList<>();
        if (keys == null) return out;
        for (Map<String, Object> k : keys) {
            if (!kty.equals(k.get("kty"))) continue;
            if (kid != null && !kid.equals(String.valueOf(k.get("kid")))) continue;
            if (k.get("use") != null && !"sig".equals(k.get("use"))) continue;
            out.add(k);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private void load() {
        List<Map<String, Object>> all = new ArrayList<>();
        boolean read = false;
        for (String src : jwks) {
            try {
                String text;
                if (src.toLowerCase(Locale.ROOT).startsWith("http://") || src.toLowerCase(Locale.ROOT).startsWith("https://")) {
                    java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL(src).openConnection(java.net.Proxy.NO_PROXY);
                    c.setConnectTimeout(5000); c.setReadTimeout(5000);
                    try (java.io.InputStream in = c.getInputStream()) { text = new String(in.readAllBytes(), StandardCharsets.UTF_8); }
                } else text = new String(java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(src)), StandardCharsets.UTF_8);
                Object j = Json.parse(text);
                Object ks = j instanceof Map ? ((Map<String, Object>) j).get("keys") : null;
                if (!(ks instanceof List)) continue;
                for (Object k : (List<Object>) ks) if (k instanceof Map) all.add((Map<String, Object>) k);
                read = true;
            } catch (Exception e) {
                System.err.println("MSC Logger: cannot read the JWKS " + src + ": " + e.getMessage());
            }
        }
        loadedAt = System.currentTimeMillis();
        if (read) keys = all;
    }

    private static BigInteger b64int(Object v) { return new BigInteger(1, Base64.getUrlDecoder().decode(String.valueOf(v))); }

    private static PublicKey publicKey(Map<String, Object> jwk) throws Exception {
        if ("RSA".equals(jwk.get("kty")))
            return KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(b64int(jwk.get("n")), b64int(jwk.get("e"))));
        String crv = String.valueOf(jwk.get("crv"));
        String name = crv.equals("P-256") ? "secp256r1" : crv.equals("P-384") ? "secp384r1" : crv.equals("P-521") ? "secp521r1" : null;
        if (name == null) throw new IllegalArgumentException("unsupported curve " + crv);
        AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
        ap.init(new ECGenParameterSpec(name));
        return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(b64int(jwk.get("x")), b64int(jwk.get("y"))),
                ap.getParameterSpec(ECParameterSpec.class)));
    }

    @SuppressWarnings("unchecked")
    static PresentedToken load(Object o) {
        if (!(o instanceof Map)) return null;
        Map<String, Object> m = (Map<String, Object>) o;
        PresentedToken p = new PresentedToken();
        p.bearer = Boolean.TRUE.equals(m.get("bearer"));
        String[] names = {"cookies", "headers", "params", "actors", "jwks", "json"};
        List<List<String>> lists = List.of(p.cookies, p.headers, p.params, p.actors, p.jwks, p.json);
        for (int i = 0; i < names.length; i++) {
            Object v = m.get(names[i]);
            if (v instanceof List) for (Object x : (List<Object>) v) lists.get(i).add(String.valueOf(x));
            else if (v instanceof String) lists.get(i).add((String) v);
        }
        return p;
    }
}
