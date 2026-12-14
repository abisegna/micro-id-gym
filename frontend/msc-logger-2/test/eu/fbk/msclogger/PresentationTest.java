package eu.fbk.msclogger;

import eu.fbk.msclogger.conformance.Checker;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * Tests of the token presentation (Logger fields "presented_token.*" and the Checker constraints "presented" and
 * "notServedIfViolated"): java -cp ... eu.fbk.msclogger.PresentationTest config.json model.json workdir
 * Keys are generated at run time; the JWKS is written to workdir.
 */
public final class PresentationTest {
    private static int failures = 0;

    private static void check(boolean ok, String what) {
        System.out.println((ok ? "PASS " : "FAIL ") + what);
        if (!ok) failures++;
    }

    private static byte[] b(String s) { return s.replace("\n", "\r\n").getBytes(StandardCharsets.ISO_8859_1); }
    private static String u(byte[] x) { return Base64.getUrlEncoder().withoutPadding().encodeToString(x); }
    private static String u(String s) { return u(s.getBytes(StandardCharsets.UTF_8)); }
    private static byte[] unsigned(java.math.BigInteger i, int len) {
        byte[] a = i.toByteArray(), o = new byte[len];
        int n = Math.min(a.length, len);
        System.arraycopy(a, a.length - n, o, len - n, n);
        return o;
    }

    private static String jwt(String header, String claims, String jca, java.security.PrivateKey key) throws Exception {
        // Test tokens carry iat (required by R11) unless the claims already set it.
        if (!claims.contains("\"iat\"") && claims.endsWith("}")) claims = claims.substring(0, claims.length() - 1) + ",\"iat\":" + (System.currentTimeMillis() / 1000) + "}";
        String signed = u(header) + "." + u(claims);
        if (key == null) return signed + ".";
        Signature s = Signature.getInstance(jca);
        s.initSign(key);
        s.update(signed.getBytes(StandardCharsets.US_ASCII));
        return signed + "." + u(s.sign());
    }

    private static String v(Event e, String f) { return e.metadata.get(f) == null ? null : e.metadata.get(f)[0]; }

    private static List<String> codes(Checker c, List<Event> events) {
        List<Map<String, Object>> run = new ArrayList<>();
        for (Event e : events) run.add(e.toMap());
        List<String> out = new ArrayList<>();
        for (Checker.Violation x : c.check(run)) if (!out.contains(x.code)) out.add(x.code);
        java.util.Collections.sort(out);
        return out;
    }

    private static String status(Checker c, String id) {
        for (Map<String, Object> ev : c.evaluations) if (id.equals(ev.get("id"))) return String.valueOf(ev.get("status"));
        return null;
    }

    public static void main(String[] args) throws Exception {
        Path work = Paths.get(args[2]);
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048);
        KeyPair rsa = g.generateKeyPair(), other = g.generateKeyPair();
        KeyPairGenerator eg = KeyPairGenerator.getInstance("EC"); eg.initialize(256);
        KeyPair ec = eg.generateKeyPair();
        RSAPublicKey rp = (RSAPublicKey) rsa.getPublic();
        ECPublicKey ep = (ECPublicKey) ec.getPublic();
        Path jwks = work.resolve("test-jwks.json");
        Files.write(jwks, ("{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"k1\",\"use\":\"sig\",\"n\":\"" + u(unsigned(rp.getModulus(), 256)) + "\",\"e\":\"" + u(unsigned(rp.getPublicExponent(), 3))
                + "\"},{\"kty\":\"EC\",\"kid\":\"e1\",\"crv\":\"P-256\",\"x\":\"" + u(unsigned(ep.getW().getAffineX(), 32)) + "\",\"y\":\"" + u(unsigned(ep.getW().getAffineY(), 32)) + "\"}]}").getBytes(StandardCharsets.UTF_8));

        Config cfg = Config.load(Paths.get(args[0]));
        cfg.webapp = ""; cfg.eventLog = "";
        Config.Endpoint app = new Config.Endpoint();
        app.actor = "Client"; app.host = "localhost:5050"; app.path = "/app";
        cfg.endpoints.add(app);
        Config.LabelRule lr = new Config.LabelRule();
        lr.label = "AppAccess"; lr.generic = "Request"; lr.path = "/app";
        cfg.labels.add(lr);

        // ---- without "presentedTokens" nothing is recorded -------------------------------------------------------
        long now = System.currentTimeMillis();
        String good = jwt("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}", "{\"iss\":\"http://idp\",\"aud\":\"rp\",\"azp\":\"rp\",\"sub\":\"u1\",\"exp\":" + (now / 1000 + 300) + ",\"iat\":" + (now / 1000) + "}", "SHA256withRSA", rsa.getPrivate());
        Pipeline p0 = new Pipeline(cfg);
        List<Event> ev = p0.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + good + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(ev.get(0).metadata.keySet().stream().noneMatch(k -> k.startsWith("presented_token")), "no presentation fields without the presentedTokens configuration");

        cfg.presentedTokens = new PresentedToken();
        cfg.presentedTokens.bearer = true;
        cfg.presentedTokens.cookies.add("JWT");
        cfg.presentedTokens.params.add("access_token");
        cfg.presentedTokens.actors.add("Client");
        cfg.presentedTokens.jwks.add(jwks.toString());
        cfg.exportAll = true;
        Pipeline p = new Pipeline(cfg);
        Checker ck = Checker.load(Paths.get(args[1]));

        // ---- conforming presentation as bearer -------------------------------------------------------------------
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + good + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        Event r = ev.get(0);
        check("bearer".equals(v(r, "presented_token.via")) && "jwt".equals(v(r, "presented_token.format")), "bearer JWT recognised");
        check("rp".equals(v(r, "presented_token.aud")) && "http://idp".equals(v(r, "presented_token.iss")) && "rp".equals(v(r, "presented_token.azp")), "aud, iss, azp recorded");
        check("RS256".equals(v(r, "presented_token.alg")) && "JWT".equals(v(r, "presented_token.typ")) && "k1".equals(v(r, "presented_token.kid")), "alg, typ, kid recorded");
        check("present".equals(v(r, "presented_token.sub")), "sub recorded as present, not by value");
        check("valid".equals(v(r, "presented_token.time")), "token within its validity");
        check("valid".equals(v(r, "presented_token.signature")), "RS256 signature verified under the JWKS");
        check(p.tag(good).equals(v(r, "presented_token")), "the token is recorded as an HMAC tag");
        check(r.headers.stream().noneMatch(h -> h[1].contains(good)) && !Json.write(r.toMap()).contains(good), "the token value reaches neither the event nor its headers");
        check(codes(ck, ev).isEmpty(), "conforming presentation: no violation: " + codes(ck, ev));
        check("pass".equals(status(ck, "R1")) && "pass".equals(status(ck, "R5")) && "pass".equals(status(ck, "R6")), "R1, R5, R6 pass");

        // ---- foreign audience, served (affected) and rejected (fixed), in a cookie ------------------------------
        String foreign = jwt("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}", "{\"iss\":\"http://idp\",\"aud\":[\"other\",\"another\"],\"sub\":\"u1\",\"exp\":" + (now / 1000 + 300) + "}", "SHA256withRSA", rsa.getPrivate());
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nCookie: a=b; JWT=" + foreign + "; c=d\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("cookie:JWT".equals(v(ev.get(0), "presented_token.via")) && "other,another".equals(v(ev.get(0), "presented_token.aud")), "cookie JWT with a list audience");
        check(codes(ck, ev).equals(List.of("constraint:R1", "constraint:R6")), "foreign aud served: R1 and R6: " + codes(ck, ev));
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nCookie: JWT=" + foreign + "\n\n"), b("HTTP/1.1 401 Unauthorized\n\n"), "localhost:5050"));
        check(codes(ck, ev).equals(List.of("constraint:R1")) && "pass".equals(status(ck, "R6")), "foreign aud rejected: R1 only, R6 passes: " + codes(ck, ev));
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nCookie: JWT=" + foreign + "\n\n"), b("HTTP/1.1 302 Found\nLocation: /login\n\n"), "localhost:5050"));
        check(codes(ck, ev).equals(List.of("constraint:R1")), "foreign aud answered with a redirection: not served");
        String multi = jwt("{\"alg\":\"RS256\",\"kid\":\"k1\"}", "{\"iss\":\"http://idp\",\"aud\":[\"other\",\"rp\"],\"exp\":" + (now / 1000 + 300) + "}", "SHA256withRSA", rsa.getPrivate());
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + multi + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(codes(ck, ev).isEmpty(), "an audience list that contains the party conforms: " + codes(ck, ev));

        // ---- issuer, expiry, alg none, signature ------------------------------------------------------------------
        String badIss = jwt("{\"alg\":\"RS256\",\"kid\":\"k1\"}", "{\"iss\":\"http://evil\",\"aud\":\"rp\",\"exp\":" + (now / 1000 + 300) + "}", "SHA256withRSA", rsa.getPrivate());
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + badIss + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(codes(ck, ev).equals(List.of("constraint:R2", "constraint:R6")), "untrusted issuer served: R2 and R6: " + codes(ck, ev));
        String expired = jwt("{\"alg\":\"RS256\",\"kid\":\"k1\"}", "{\"iss\":\"http://idp\",\"aud\":\"rp\",\"exp\":" + (now / 1000 - 10) + "}", "SHA256withRSA", rsa.getPrivate());
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + expired + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("expired".equals(v(ev.get(0), "presented_token.time")) && codes(ck, ev).equals(List.of("constraint:R3", "constraint:R6")), "expired token served: R3 and R6: " + codes(ck, ev));
        String none = jwt("{\"alg\":\"none\"}", "{\"iss\":\"http://idp\",\"aud\":\"rp\",\"exp\":" + (now / 1000 + 300) + "}", null, null);
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + none + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("absent".equals(v(ev.get(0), "presented_token.signature")) && codes(ck, ev).equals(List.of("constraint:R4", "constraint:R5", "constraint:R6")), "alg none served: R4, R5, R6: " + codes(ck, ev));
        String forged = jwt("{\"alg\":\"RS256\",\"kid\":\"k1\"}", "{\"iss\":\"http://idp\",\"aud\":\"rp\",\"exp\":" + (now / 1000 + 300) + "}", "SHA256withRSA", other.getPrivate());
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + forged + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("invalid".equals(v(ev.get(0), "presented_token.signature")) && codes(ck, ev).equals(List.of("constraint:R5", "constraint:R6")), "forged signature served: R5 and R6: " + codes(ck, ev));
        String unknownKid = jwt("{\"alg\":\"RS256\",\"kid\":\"zz\"}", "{\"iss\":\"http://idp\",\"aud\":\"rp\",\"exp\":" + (now / 1000 + 300) + "}", "SHA256withRSA", other.getPrivate());
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + unknownKid + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("untrusted-key".equals(v(ev.get(0), "presented_token.signature")) && codes(ck, ev).equals(List.of("constraint:R5", "constraint:R6")), "a kid that the JWKS does not have: untrusted key, R5 and R6: " + codes(ck, ev));
        String es = jwt("{\"alg\":\"ES256\",\"kid\":\"e1\"}", "{\"iss\":\"http://idp\",\"aud\":\"rp\",\"exp\":" + (now / 1000 + 300) + "}", "SHA256withECDSAinP1363Format", ec.getPrivate());
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + es + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("valid".equals(v(ev.get(0), "presented_token.signature")) && codes(ck, ev).isEmpty(), "ES256 signature verified");
        String hs = u("{\"alg\":\"HS256\"}") + "." + u("{\"iss\":\"http://idp\",\"aud\":\"rp\",\"exp\":" + (now / 1000 + 300) + ",\"iat\":" + (now / 1000) + "}") + ".AAAA";
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + hs + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("unverifiable".equals(v(ev.get(0), "presented_token.signature")) && codes(ck, ev).isEmpty() && "not evaluable".equals(status(ck, "R5")), "HS256: signature unverifiable, R5 not evaluable");
        check("HS256".equals(v(ev.get(0), "presented_token.alg")), "HS256: the alg of the header is recorded (public header, not the signature)");
        check(codes(ck, ev).isEmpty() && "not evaluable".equals(status(ck, "R7")), "R7 empty-safe: no allowedAlgorithms configured, HS256 not violated, R7 not evaluable");
        // R7 with a configured set: the same model with allowedAlgorithms = [RS256, ES256]
        String shipped = new String(Files.readAllBytes(Paths.get(args[1])), StandardCharsets.UTF_8);
        String withSet = shipped.replace("\"allowedAlgorithms\": []", "\"allowedAlgorithms\": [\"RS256\", \"ES256\"]");
        check(!withSet.equals(shipped), "model with allowedAlgorithms configured");
        Path setModel = work.resolve("model-r7-set.json");
        Files.write(setModel, withSet.getBytes(StandardCharsets.UTF_8));
        Checker ck7 = Checker.load(setModel);
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + hs + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(codes(ck7, ev).equals(List.of("constraint:R6", "constraint:R7")) && "fail".equals(status(ck7, "R7")), "HS256 not in the configured set, served: R7 and R6: " + codes(ck7, ev));
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + hs + "\n\n"), b("HTTP/1.1 401 Unauthorized\n\n"), "localhost:5050"));
        check(codes(ck7, ev).equals(List.of("constraint:R7")) && "pass".equals(status(ck7, "R6")), "HS256 not in the configured set, rejected: R7 only, R6 passes: " + codes(ck7, ev));
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + good + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(codes(ck7, ev).isEmpty() && "pass".equals(status(ck7, "R7")), "RS256 in the configured set: R7 passes");

        // ---- opaque token, query parameter, no presentation ------------------------------------------------------
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer 0123456789abcdef0123\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("opaque".equals(v(ev.get(0), "presented_token.format")) && v(ev.get(0), "presented_token.aud") == null, "opaque token: only the format is recorded");
        check(codes(ck, ev).isEmpty() && "not evaluable".equals(status(ck, "R1")) && "not evaluable".equals(status(ck, "R6")), "opaque token: requirements not evaluable, not violated");
        ev = p.process(new HttpExchange("8081", now, b("GET /app?access_token=" + foreign + " HTTP/1.1\nHost: localhost:5050\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("query:access_token".equals(v(ev.get(0), "presented_token.via")) && codes(ck, ev).equals(List.of("constraint:R1", "constraint:R6")), "token in a query parameter");
        check(!Json.write(ev.get(0).toMap()).contains(foreign) && ev.get(0).payload.stream().noneMatch(x -> x[2].contains(foreign)), "token in a query parameter redacted");
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\n\n"), b("HTTP/1.1 401 Unauthorized\n\n"), "localhost:5050"));
        check(codes(ck, ev).equals(List.of("missing:presentation")), "no presentation in the capture is reported: " + codes(ck, ev));
        ev = p.process(new HttpExchange("8081", now, b("GET /authorize?response_type=code&client_id=rp HTTP/1.1\nHost: localhost:8080\nAuthorization: Bearer " + foreign + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:8080"));
        check(v(ev.get(0), "presented_token.format") == null, "a token sent to an actor outside \"actors\" is not a presentation");

        // ---- two presentations in a capture: the conforming one does not hide the violating one ------------------
        List<Event> two = new ArrayList<>(p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + good + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050")));
        two.addAll(p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + foreign + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050")));
        check(codes(ck, two).equals(List.of("constraint:R1", "constraint:R6")), "conforming then foreign presentation: R1 and R6");

        // ---- a token in a JSON request body (presentedTokens "json"), and the other sources still work ----------------
        PresentedToken jp = new PresentedToken();
        jp.json.add("token");
        jp.json.add("data.access_token");
        jp.actors.add("Client");
        jp.jwks.add(jwks.toString());
        cfg.presentedTokens = jp;
        Pipeline pj = new Pipeline(cfg);
        String jsonBody = "{\"token\":\"" + good + "\"}";
        ev = pj.process(new HttpExchange("8081", now, b("POST /app HTTP/1.1\nHost: localhost:5050\nContent-Type: application/json\n\n" + jsonBody), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        r = ev.get(0);
        check("json:token".equals(v(r, "presented_token.via")) && "jwt".equals(v(r, "presented_token.format")) && "rp".equals(v(r, "presented_token.aud")), "token in a JSON body field recognised");
        check(pj.tag(good).equals(v(r, "presented_token")), "the JSON token is recorded as an HMAC tag");
        check(r.headers.stream().noneMatch(h -> h[1].contains(good)) && !Json.write(r.toMap()).contains(good) && !r.body.contains(good), "the JSON token value reaches neither the event nor its body");
        check(codes(ck, ev).isEmpty(), "conforming JSON presentation: no violation: " + codes(ck, ev));
        ev = pj.process(new HttpExchange("8081", now, b("POST /app HTTP/1.1\nHost: localhost:5050\nContent-Type: application/json\n\n{\"data\":{\"access_token\":\"" + foreign + "\"}}"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("json:data.access_token".equals(v(ev.get(0), "presented_token.via")) && codes(ck, ev).equals(List.of("constraint:R1", "constraint:R6")), "nested JSON field (dotted path): R1 and R6");
        ev = pj.process(new HttpExchange("8081", now, b("POST /app HTTP/1.1\nHost: localhost:5050\nContent-Type: application/json\n\n{\"other\":\"x\",\"token\":3}"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(ev.get(0).metadata.keySet().stream().noneMatch(k -> k.startsWith("presented_token")), "key absent or not a string: nothing recorded");
        ev = pj.process(new HttpExchange("8081", now, b("POST /app HTTP/1.1\nHost: localhost:5050\nContent-Type: application/json\n\n{\"token\": \"" + good), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(ev.size() == 2 && ev.get(0).metadata.keySet().stream().noneMatch(k -> k.startsWith("presented_token")), "body that is not JSON: no crash, nothing recorded");
        ev = pj.process(new HttpExchange("8081", now, b("POST /app HTTP/1.1\nHost: localhost:5050\nContent-Type: text/plain\n\ntoken=" + good), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(ev.size() == 2 && ev.get(0).metadata.keySet().stream().noneMatch(k -> k.startsWith("presented_token")), "text body with a token but no JSON: nothing recorded");
        jp.bearer = true; jp.cookies.add("JWT"); jp.params.add("access_token");
        ev = pj.process(new HttpExchange("8081", now, b("POST /app HTTP/1.1\nHost: localhost:5050\nContent-Type: application/x-www-form-urlencoded\n\naccess_token=" + foreign), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("body:access_token".equals(v(ev.get(0), "presented_token.via")) && codes(ck, ev).equals(List.of("constraint:R1", "constraint:R6")), "form parameter still recorded with JSON configured");
        ev = pj.process(new HttpExchange("8081", now, b("POST /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + good + "\nContent-Type: application/json\n\n{\"token\":\"" + foreign + "\"}"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("bearer".equals(v(ev.get(0), "presented_token.via")) && "1".equals(v(ev.get(0), "presented_token.others")) && codes(ck, ev).isEmpty(), "bearer takes precedence over a JSON field; the other is counted");
        ev = pj.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nCookie: JWT=" + good + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("cookie:JWT".equals(v(ev.get(0), "presented_token.via")) && codes(ck, ev).isEmpty(), "cookie still recorded with JSON configured");
        PresentedToken noJson = new PresentedToken();
        noJson.bearer = true;
        noJson.actors.add("Client");
        cfg.presentedTokens = noJson;
        ev = new Pipeline(cfg).process(new HttpExchange("8081", now, b("POST /app HTTP/1.1\nHost: localhost:5050\nContent-Type: application/json\n\n" + jsonBody), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(ev.get(0).metadata.keySet().stream().noneMatch(k -> k.startsWith("presented_token")), "without a \"json\" source the JSON body is not read");

        // ---- R8: the scope of the token covers the requested resource (RFC 6749, Section 7) -----------------------------
        PresentedToken pt8 = new PresentedToken();
        pt8.bearer = true;
        pt8.actors.add("Client");
        pt8.jwks.add(jwks.toString());
        cfg.presentedTokens = pt8;
        Pipeline p8 = new Pipeline(cfg);
        Map<String, Object> m8 = (Map<String, Object>) Json.parse(new String(Files.readAllBytes(Paths.get(args[1])), StandardCharsets.UTF_8));
        String base8 = "{\"iss\":\"http://idp\",\"aud\":\"rp\",\"sub\":\"u1\",\"exp\":" + (now / 1000 + 300);
        String foo = jwt("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}", base8 + ",\"scope\":\"foo\"}", "SHA256withRSA", rsa.getPrivate());
        String fooBar = jwt("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}", base8 + ",\"scope\":\"openid foo  bar\"}", "SHA256withRSA", rsa.getPrivate());
        String noScope = jwt("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}", base8 + "}", "SHA256withRSA", rsa.getPrivate());
        ev = p8.process(new HttpExchange("8081", now, b("GET /app/bar?x=1 HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + foo + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("foo".equals(v(ev.get(0), "presented_token.scope")) && codes(ck, ev).isEmpty() && "not evaluable".equals(status(ck, "R8")),
                "R8 empty-safe: no requiredScopes configured, not evaluable: " + codes(ck, ev));
        Map<String, Object> rs = new java.util.LinkedHashMap<>();
        rs.put("/app/foo", "foo"); rs.put("/app/bar*", "bar"); rs.put("POST /app/bar*", "bar write"); rs.put("/app/both", "foo bar");
        ((Map<String, Object>) m8.get("presentation")).put("requiredScopes", rs);
        Checker ck8 = new Checker(m8);
        check(codes(ck8, ev).equals(List.of("constraint:R6", "constraint:R8")) && "fail".equals(status(ck8, "R8")), "scope foo presented where bar is required, served: R8 and R6: " + codes(ck8, ev));
        ev = p8.process(new HttpExchange("8081", now, b("GET /app/bar HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + foo + "\n\n"), b("HTTP/1.1 403 Forbidden\n\n"), "localhost:5050"));
        check(codes(ck8, ev).equals(List.of("constraint:R8")) && "pass".equals(status(ck8, "R6")), "the same presentation refused with 403: R8 only, R6 passes: " + codes(ck8, ev));
        ev = p8.process(new HttpExchange("8081", now, b("GET /app/foo HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + foo + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(codes(ck8, ev).isEmpty() && "pass".equals(status(ck8, "R8")), "scope foo where foo is required: R8 passes: " + codes(ck8, ev));
        ev = p8.process(new HttpExchange("8081", now, b("GET /app/both HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + fooBar + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(codes(ck8, ev).isEmpty() && "pass".equals(status(ck8, "R8")), "space-delimited scope with both required values: R8 passes: " + codes(ck8, ev));
        ev = p8.process(new HttpExchange("8081", now, b("GET /app/both HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + foo + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(codes(ck8, ev).contains("constraint:R8"), "one of two required scopes is missing: R8: " + codes(ck8, ev));
        ev = p8.process(new HttpExchange("8081", now, b("POST /app/bar HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + fooBar + "\nContent-Length: 0\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(codes(ck8, ev).contains("constraint:R8"), "the entry with the method applies to POST (bar write required, write missing): R8: " + codes(ck8, ev));
        ev = p8.process(new HttpExchange("8081", now, b("GET /app/other HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + foo + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(codes(ck8, ev).isEmpty() && "not evaluable".equals(status(ck8, "R8")), "a path with no entry is not evaluated: " + codes(ck8, ev));
        ev = p8.process(new HttpExchange("8081", now, b("GET /app/bar HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + noScope + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(codes(ck8, ev).isEmpty() && "not evaluable".equals(status(ck8, "R8")), "a token without the scope claim: R8 not evaluable, not violated: " + codes(ck8, ev));

        // ---- R9: token kind (RFC 9068 typ, RFC 6749 refresh tokens not to a resource server) ------------------------
        Map<String, Object> m9 = (Map<String, Object>) Json.parse(new String(Files.readAllBytes(Paths.get(args[1])), StandardCharsets.UTF_8));
        String exp9 = "\"exp\":" + (now / 1000 + 300);
        String at9 = jwt("{\"alg\":\"RS256\",\"typ\":\"at+jwt\",\"kid\":\"k1\"}", "{\"iss\":\"http://idp\",\"aud\":\"rp\"," + exp9 + "}", "SHA256withRSA", rsa.getPrivate());
        String refresh9 = jwt("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}", "{\"iss\":\"http://idp\",\"aud\":\"rp\",\"typ\":\"Refresh\",\"token_use\":\"refresh_token\"," + exp9 + "}", "SHA256withRSA", rsa.getPrivate());
        String logout9 = jwt("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}", "{\"iss\":\"http://idp\",\"aud\":\"rp\",\"typ\":\"Logout\"," + exp9 + "}", "SHA256withRSA", rsa.getPrivate());
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + at9 + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("access".equals(v(ev.get(0), "presented_token.kind")), "an at+jwt token has kind access");
        check(codes(ck, ev).isEmpty() && "not evaluable".equals(status(ck, "R9")), "R9 empty-safe: no acceptedKinds configured, not evaluable: " + codes(ck, ev));
        ((Map<String, Object>) m9.get("presentation")).put("acceptedKinds", List.of("access"));
        Checker ck9 = new Checker(m9);
        check(codes(ck9, ev).isEmpty() && "pass".equals(status(ck9, "R9")), "an access token where access is accepted: R9 passes: " + codes(ck9, ev));
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + refresh9 + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("refresh".equals(v(ev.get(0), "presented_token.kind")), "a token with token_use refresh_token has kind refresh");
        check(codes(ck9, ev).equals(List.of("constraint:R6", "constraint:R9")) && "fail".equals(status(ck9, "R9")), "a refresh token served by the resource server: R9 and R6: " + codes(ck9, ev));
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + refresh9 + "\n\n"), b("HTTP/1.1 401 Unauthorized\n\n"), "localhost:5050"));
        check(codes(ck9, ev).equals(List.of("constraint:R9")) && "pass".equals(status(ck9, "R6")), "the same refresh token refused: R9 only, R6 passes: " + codes(ck9, ev));
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + logout9 + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("logout".equals(v(ev.get(0), "presented_token.kind")) && codes(ck9, ev).equals(List.of("constraint:R6", "constraint:R9")), "a logout token served: R9 and R6: " + codes(ck9, ev));

        // ---- R9, kind from the role at issuance (RFC 6749, Section 5.1) for tokens that carry no kind field ----------
        check("header typ".equals(v(p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + at9 + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050")).get(0), "presented_token.kind_source")),
                "kind_source names the field that decided the kind (header typ)");
        Pipeline pi9 = new Pipeline(cfg);
        String plainA = jwt("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}", "{\"iss\":\"http://idp\",\"aud\":\"rp\",\"jti\":\"a\",\"iat\":" + (now / 1000) + "," + exp9 + "}", "SHA256withRSA", rsa.getPrivate());
        String plainR = jwt("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}", "{\"iss\":\"http://idp\",\"aud\":\"rp\",\"jti\":\"r\",\"iat\":" + (now / 1000) + "," + exp9 + "}", "SHA256withRSA", rsa.getPrivate());
        String plainX = jwt("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}", "{\"iss\":\"http://idp\",\"aud\":\"rp\",\"jti\":\"x\",\"iat\":" + (now / 1000) + "," + exp9 + "}", "SHA256withRSA", rsa.getPrivate());
        ev = pi9.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + plainA + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("other".equals(v(ev.get(0), "presented_token.kind")) && "none".equals(v(ev.get(0), "presented_token.kind_source")),
                "a token with no kind field and no token response in the capture: kind other, source none");
        String tokenResponse = "{\"access_token\":\"" + plainA + "\",\"token_type\":\"bearer\",\"refresh_token\":\"" + plainR + "\",\"expires_in\":300}";
        pi9.process(new HttpExchange("8081", now, b("POST /app/token HTTP/1.1\nHost: localhost:5050\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 29\n\ngrant_type=client_credentials"),
                b("HTTP/1.1 200 OK\nContent-Type: application/json\n\n" + tokenResponse), "localhost:5050"));
        ev = pi9.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + plainA + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("access".equals(v(ev.get(0), "presented_token.kind")) && "issuance".equals(v(ev.get(0), "presented_token.kind_source")) && codes(ck9, ev).isEmpty(),
                "the value issued as access_token: kind access, source issuance, R9 passes: " + codes(ck9, ev));
        ev = pi9.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + plainR + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("refresh".equals(v(ev.get(0), "presented_token.kind")) && "issuance".equals(v(ev.get(0), "presented_token.kind_source")) && codes(ck9, ev).equals(List.of("constraint:R6", "constraint:R9")),
                "the value issued as refresh_token, served: kind refresh, R9 and R6: " + codes(ck9, ev));
        ev = pi9.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + plainR + "\n\n"), b("HTTP/1.1 401 Unauthorized\n\n"), "localhost:5050"));
        check(codes(ck9, ev).equals(List.of("constraint:R9")), "the same refresh token refused: R9 only: " + codes(ck9, ev));
        ev = pi9.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + plainX + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("other".equals(v(ev.get(0), "presented_token.kind")) && "none".equals(v(ev.get(0), "presented_token.kind_source")),
                "a token that no token response of the capture issued: kind other");
        // the header and the claims decide when they tell the kind: an at+jwt returned as refresh_token stays access
        pi9.process(new HttpExchange("8081", now, b("POST /app/token HTTP/1.1\nHost: localhost:5050\nContent-Length: 0\n\n"),
                b("HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"access_token\":\"" + plainX + "\",\"refresh_token\":\"" + at9 + "\"}"), "localhost:5050"));
        ev = pi9.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + at9 + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("access".equals(v(ev.get(0), "presented_token.kind")) && "header typ".equals(v(ev.get(0), "presented_token.kind_source")),
                "the typ header decides over the role at issuance");
        // a value carried in both roles decides nothing; an error response and a non-JSON body issue nothing
        pi9.process(new HttpExchange("8081", now, b("POST /app/token HTTP/1.1\nHost: localhost:5050\nContent-Length: 0\n\n"),
                b("HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"access_token\":\"" + plainR + "\"}"), "localhost:5050"));
        ev = pi9.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + plainR + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("other".equals(v(ev.get(0), "presented_token.kind")) && "none".equals(v(ev.get(0), "presented_token.kind_source")),
                "a value issued in both roles: kind other");
        Pipeline pj9 = new Pipeline(cfg);
        pj9.process(new HttpExchange("8081", now, b("POST /app/token HTTP/1.1\nHost: localhost:5050\nContent-Length: 0\n\n"),
                b("HTTP/1.1 400 Bad Request\nContent-Type: application/json\n\n" + tokenResponse), "localhost:5050"));
        pj9.process(new HttpExchange("8081", now, b("POST /app/token HTTP/1.1\nHost: localhost:5050\nContent-Length: 0\n\n"),
                b("HTTP/1.1 200 OK\nContent-Type: text/plain\n\n" + tokenResponse), "localhost:5050"));
        ev = pj9.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + plainA + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check("other".equals(v(ev.get(0), "presented_token.kind")), "an error response or a non-JSON body issues no token: kind other");
        // an opaque token keeps no kind field (R9 not evaluated), whatever its role at issuance
        pj9.process(new HttpExchange("8081", now, b("POST /app/token HTTP/1.1\nHost: localhost:5050\nContent-Length: 0\n\n"),
                b("HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"access_token\":\"opaque-0123456789abcdef\"}"), "localhost:5050"));
        ev = pj9.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer opaque-0123456789abcdef\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(v(ev.get(0), "presented_token.kind") == null && v(ev.get(0), "presented_token.kind_source") == null, "an opaque token has no kind field");

        // ---- R10, R10b: the token was issued to a client the consumer accepts (OIDC Core azp, RFC 9068 client_id) ----
        Map<String, Object> m10 = (Map<String, Object>) Json.parse(new String(Files.readAllBytes(Paths.get(args[1])), StandardCharsets.UTF_8));
        String own10 = jwt("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}", "{\"iss\":\"http://idp\",\"aud\":\"rp\",\"azp\":\"rp\"," + exp9 + "}", "SHA256withRSA", rsa.getPrivate());
        String other10 = jwt("{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"k1\"}", "{\"iss\":\"http://idp\",\"aud\":\"rp\",\"azp\":\"other-app\"," + exp9 + "}", "SHA256withRSA", rsa.getPrivate());
        String cid10 = jwt("{\"alg\":\"RS256\",\"typ\":\"at+jwt\",\"kid\":\"k1\"}", "{\"iss\":\"http://idp\",\"aud\":\"rp\",\"client_id\":\"other-app\"," + exp9 + "}", "SHA256withRSA", rsa.getPrivate());
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + other10 + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(codes(ck, ev).isEmpty() && "not evaluable".equals(status(ck, "R10")) && "not evaluable".equals(status(ck, "R10b")), "R10 empty-safe: no authorizedParties configured, not evaluable: " + codes(ck, ev));
        ((Map<String, Object>) m10.get("presentation")).put("authorizedParties", List.of("rp"));
        Checker ck10 = new Checker(m10);
        check(codes(ck10, ev).equals(List.of("constraint:R10", "constraint:R6")) && "not evaluable".equals(status(ck10, "R10b")), "a token issued to another client, served: R10 and R6: " + codes(ck10, ev));
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + other10 + "\n\n"), b("HTTP/1.1 401 Unauthorized\n\n"), "localhost:5050"));
        check(codes(ck10, ev).equals(List.of("constraint:R10")) && "pass".equals(status(ck10, "R6")), "the same token refused: R10 only, R6 passes: " + codes(ck10, ev));
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + own10 + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(codes(ck10, ev).isEmpty() && "pass".equals(status(ck10, "R10")), "a token issued to the consumer: R10 passes: " + codes(ck10, ev));
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + cid10 + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(codes(ck10, ev).equals(List.of("constraint:R10b", "constraint:R6")) && "not evaluable".equals(status(ck10, "R10")), "a token with client_id of another client, served: R10b and R6: " + codes(ck10, ev));
        ev = p.process(new HttpExchange("8081", now, b("GET /app HTTP/1.1\nHost: localhost:5050\nAuthorization: Bearer " + at9 + "\n\n"), b("HTTP/1.1 200 OK\n\nok"), "localhost:5050"));
        check(codes(ck10, ev).isEmpty() && "not evaluable".equals(status(ck10, "R10")) && "not evaluable".equals(status(ck10, "R10b")), "a token without azp and client_id: R10 and R10b not evaluable, not violated: " + codes(ck10, ev));

        System.out.println(failures == 0 ? "ALL TESTS PASSED" : failures + " TEST(S) FAILED");
        if (failures > 0) System.exit(1);
    }
}
