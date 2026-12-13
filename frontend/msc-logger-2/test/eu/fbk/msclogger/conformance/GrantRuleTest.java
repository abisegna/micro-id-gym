package eu.fbk.msclogger.conformance;

import eu.fbk.msclogger.Json;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Tests of the requirements on the use of a grant at the authorization server (I14 single use and I15 lifetime of the
 * authorization code, I16 client authentication of the refresh grant, I2b/I3b the authenticated client of the token
 * request): java -cp ... eu.fbk.msclogger.conformance.GrantRuleTest reference-oidc-idp-code.json
 */
public final class GrantRuleTest {
    private static int failures = 0;
    private static int seq = 0;

    private static void check(boolean ok, String what) {
        System.out.println((ok ? "PASS " : "FAIL ") + what);
        if (!ok) failures++;
    }

    /** An event; kv = metadata name, value, ... A request gets a new exchange identifier, a response refers to req. */
    private static Map<String, Object> ev(String label, String src, String dst, long ts, Map<String, Object> req, String... kv) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("id", "e" + (++seq)); e.put("src", src); e.put("dst", dst); e.put("label", label);
        e.put("genericLabel", label.equals("Error") ? "Error" : req == null ? "Request" : "Response");
        e.put("http", req == null ? "POST /token" : label.equals("Error") ? "400" : "200");
        if (ts > 0) e.put("timestamp", (double) ts);
        e.put("status", req == null ? "sent" : "received");
        if (req == null) e.put("exchange", "x" + seq); else e.put("inResponseTo", req.get("exchange"));
        Map<String, Object> md = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            Map<String, Object> f = new LinkedHashMap<>();
            f.put("value", kv[i + 1]); f.put("location", kv[i].equals("Authorization") ? "header" : "body");
            md.put(kv[i], f);
        }
        e.put("metadata", md);
        e.put("anomalous", false); e.put("anomalies", new ArrayList<>());
        return e;
    }

    private static final long T0 = 1_797_000_000_000L;

    /** The login up to the authorization response, issued at T0. */
    private static List<Map<String, Object>> login() {
        List<Map<String, Object>> l = new ArrayList<>();
        Map<String, Object> t1 = ev("AuthRequest", "User-Agent", "AS", T0 - 500, null, "response_type", "code", "client_id", "c1", "redirect_uri", "http://rp/cb");
        ((Map<String, Object>) ((Map<String, Object>) t1.get("metadata")).get("response_type")).put("location", "query");
        ((Map<String, Object>) ((Map<String, Object>) t1.get("metadata")).get("client_id")).put("location", "query");
        ((Map<String, Object>) ((Map<String, Object>) t1.get("metadata")).get("redirect_uri")).put("location", "query");
        l.add(t1);
        Map<String, Object> t2 = ev("AuthResponse", "AS", "User-Agent", T0, t1, "Location", "http://rp/cb?code=K1", "code", "K1");
        t2.put("http", "302 -> http://rp/cb");
        l.add(t2);
        return l;
    }

    /** The login of a client that sends a PKCE code_challenge in the authorization request. */
    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> pkceLogin(String challenge) {
        List<Map<String, Object>> l = login();
        Map<String, Object> f = new LinkedHashMap<>();
        f.put("value", challenge); f.put("location", "query");
        ((Map<String, Object>) l.get(0).get("metadata")).put("code_challenge", f);
        return l;
    }

    /** Appends a token request sent at T0 + afterSeconds and its response (success or error). */
    private static void token(List<Map<String, Object>> l, long afterSeconds, boolean success, String... kv) {
        Map<String, Object> rq = ev("TokenRequest", "Client", "AS", T0 + afterSeconds * 1000, null, kv);
        l.add(rq);
        l.add(success ? ev("TokenResponse", "AS", "Client", T0 + afterSeconds * 1000 + 50, rq, "access_token", "A" + seq, "token_type", "Bearer", "refresh_token", "R1")
                : ev("Error", "AS", "Client", T0 + afterSeconds * 1000 + 50, rq, "error", "invalid_grant"));
    }

    private static List<String> codes(Checker c, List<Map<String, Object>> run) {
        List<String> out = new ArrayList<>();
        for (Checker.Violation x : c.check(run)) if (!out.contains(x.code)) out.add(x.code);
        Collections.sort(out);
        return out;
    }

    /** A copy of the model in which the key of one constraint has the value given (a deployment parameter). */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> with(Map<String, Object> model, String id, String key, Object value) {
        Map<String, Object> m = (Map<String, Object>) Json.parse(Json.write(model));
        for (Map<String, Object> c : (List<Map<String, Object>>) m.get("constraints")) if (c.get("id").equals(id)) c.put(key, new ArrayList<Object>((List<Object>) value));
        return m;
    }

    @SuppressWarnings("unchecked")
    private static void put(Map<String, Object> e, String name, String value) {
        Map<String, Object> f = new LinkedHashMap<>();
        f.put("value", value); f.put("location", "json body");
        ((Map<String, Object>) e.get("metadata")).put(name, f);
    }

    private static String status(Checker c, List<Map<String, Object>> run, String id) {
        c.check(run);
        return status(c, id);
    }

    /** The device authorization request of client d1 and its response, which issues the device code DC1. */
    private static List<Map<String, Object>> device() {
        List<Map<String, Object>> l = new ArrayList<>();
        Map<String, Object> rq = ev("DeviceAuthorizationRequest", "Client", "AS", T0, null, "client_id", "d1");
        l.add(rq);
        l.add(ev("DeviceAuthorizationResponse", "AS", "Client", T0 + 50, rq, "device_code", "DC1", "user_code", "WDJB-MJHT"));
        return l;
    }

    /** A poll of client d1 answered authorization_pending (RFC 8628, Section 3.5). */
    private static void pending(List<Map<String, Object>> l) {
        Map<String, Object> rq = ev("TokenRequest", "Client", "AS", T0 + 5000, null, "grant_type", "urn:ietf:params:oauth:grant-type:device_code", "device_code", "DC1", "client_id", "d1");
        l.add(rq);
        l.add(ev("Error", "AS", "Client", T0 + 5050, rq, "error", "authorization_pending"));
    }

    private static String status(Checker c, String id) {
        String s = null;
        for (Map<String, Object> e : c.evaluations) if (id.equals(e.get("id"))) s = String.valueOf(e.get("status"));
        return s;
    }

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Exception {
        Map<String, Object> model = (Map<String, Object>) Json.parse(new String(Files.readAllBytes(Paths.get(args[0])), StandardCharsets.UTF_8));
        for (Map<String, Object> c : (List<Map<String, Object>>) model.get("constraints"))
            if (c.get("id").equals("C1") || c.get("id").equals("I1")) ((List<Object>) c.get("values")).add("http://rp/cb");
        Checker ck = new Checker(model);
        String[] code = {"grant_type", "authorization_code", "code", "K1", "client_id", "c1", "client_secret", "redacted:s"};
        String[] codePublic = {"grant_type", "authorization_code", "code", "K1", "client_id", "c1"};
        String[] codeBasic = {"grant_type", "authorization_code", "code", "K1", "client_id", "c1", "Authorization", "Basic ..."};
        String[] refresh = {"grant_type", "refresh_token", "refresh_token", "R1", "client_id", "c1", "client_secret", "redacted:s"};
        String[] refreshBare = {"grant_type", "refresh_token", "refresh_token", "R1", "client_id", "c1"};

        // ---- conforming login ---------------------------------------------------------------------------------------
        List<Map<String, Object>> run = login();
        token(run, 1, true, code);
        check(codes(ck, run).isEmpty(), "conforming login: no violation: " + codes(ck, run));
        check("pass".equals(status(ck, "I14")) && "pass".equals(status(ck, "I15")) && "not evaluable".equals(status(ck, "I16")),
                "code used once and in time: I14 and I15 pass; no refresh request: I16 not evaluable");

        // ---- I14: single use (RFC 6749, Section 4.1.2) -----------------------------------------------------------------
        run = login(); token(run, 1, true, code); token(run, 2, false, code);
        check(!codes(ck, run).contains("constraint:I14") && "pass".equals(status(ck, "I14")), "second use refused: I14 passes: " + codes(ck, run));
        run = login(); token(run, 1, true, code); token(run, 2, true, code);
        check(codes(ck, run).contains("constraint:I14") && "fail".equals(status(ck, "I14")), "second use answered with tokens: I14: " + codes(ck, run));
        run = login(); token(run, 1, false, code); token(run, 2, true, code);
        check(!codes(ck, run).contains("constraint:I14"), "a refused attempt followed by one successful use is a single use");

        // ---- I15: lifetime (RFC 6749, Section 4.1.2: 10 minutes) -------------------------------------------------------
        run = login(); token(run, 720, true, code);
        check(codes(ck, run).equals(List.of("constraint:I15")), "code redeemed 720 s after its issue: I15 only: " + codes(ck, run));
        run = login(); token(run, 720, false, code);
        check(!codes(ck, run).contains("constraint:I15") && "pass".equals(status(ck, "I15")), "code presented after 720 s and refused: I15 passes: " + codes(ck, run));
        run = login(); token(run, 600, true, code);
        check(codes(ck, run).isEmpty(), "code redeemed exactly 600 s after its issue: within the lifetime");
        run = login(); token(run, 601, true, code);
        check(codes(ck, run).equals(List.of("constraint:I15")), "code redeemed after 601 s: I15");
        run = login(); token(run, 1, true, code);
        for (Map<String, Object> e : run) e.remove("timestamp");
        check(codes(ck, run).isEmpty() && "not evaluable".equals(status(ck, "I15")), "capture without times: I15 not evaluable, not violated");
        Map<String, Object> shorter = (Map<String, Object>) Json.parse(Json.write(model));
        for (Map<String, Object> c : (List<Map<String, Object>>) shorter.get("constraints")) if (c.get("id").equals("I15")) c.put("seconds", 60.0);
        run = login(); token(run, 90, true, code);
        check(codes(ck, run).isEmpty() && codes(new Checker(shorter), run).equals(List.of("constraint:I15")), "a deployment that declares 60 s: a code redeemed after 90 s violates I15");

        // ---- I16: client authentication of the refresh grant (RFC 6749, Section 6) ----------------------------------------
        run = login(); token(run, 1, true, code); token(run, 30, true, refresh);
        check(codes(ck, run).isEmpty() && "pass".equals(status(ck, "I16")), "authenticated refresh after the login: accepted follow-up, I16 passes: " + codes(ck, run));
        run = login(); token(run, 1, true, code); token(run, 30, true, refreshBare);
        check(codes(ck, run).equals(List.of("constraint:I16")), "refresh without the secret answered with tokens: I16 only: " + codes(ck, run));
        run = login(); token(run, 1, true, code); token(run, 30, false, refreshBare);
        check(!codes(ck, run).contains("constraint:I16") && "pass".equals(status(ck, "I16")), "refresh without the secret refused: I16 passes: " + codes(ck, run));
        run = login(); token(run, 1, true, codePublic); token(run, 30, true, refreshBare);
        check(codes(ck, run).isEmpty() && "not evaluable".equals(status(ck, "I16")), "public client (no credential in T4): I16 not evaluable: " + codes(ck, run));
        run = login(); token(run, 1, true, codeBasic); token(run, 30, true, refreshBare);
        check(codes(ck, run).contains("constraint:I16"), "client that authenticated with HTTP Basic in T4, bare refresh answered: I16");
        run = login(); token(run, 1, true, codeBasic); token(run, 30, true, "grant_type", "refresh_token", "refresh_token", "R1", "Authorization", "Basic ...");
        check(codes(ck, run).isEmpty(), "refresh authenticated with HTTP Basic: no violation: " + codes(ck, run));

        // ---- I2b/I3b: the code is redeemed by the authenticated client (RFC 6749, Sections 4.1.3 and 10.5) --------------
        String[] own = {"grant_type", "authorization_code", "code", "K1", "client_id", "c1", "Authorization", "Basic ...", "authenticated_client", "c1"};
        String[] other = {"grant_type", "authorization_code", "code", "K1", "client_id", "c1", "Authorization", "Basic ...", "authenticated_client", "c2"};
        run = login(); token(run, 1, true, own);
        check(codes(ck, run).isEmpty() && "pass".equals(status(ck, "I2b")) && "pass".equals(status(ck, "I3b")), "client redeems its own code: I2b and I3b pass: " + codes(ck, run));
        run = login(); token(run, 1, true, other);
        check(codes(ck, run).equals(List.of("constraint:I2b", "constraint:I3b")) && "pass".equals(status(ck, "I2")),
                "another client authenticates and names the victim in the body, tokens issued: I2 passes, I2b and I3b fail: " + codes(ck, run));
        run = login(); token(run, 1, false, other);
        check(codes(ck, run).contains("constraint:I2b") && !codes(ck, run).contains("constraint:I3b") && "pass".equals(status(ck, "I3b")),
                "the same request refused: I2b at the request, I3b passes: " + codes(ck, run));
        run = login(); token(run, 1, true, codePublic);
        check(codes(ck, run).isEmpty() && "not evaluable".equals(status(ck, "I2b")), "no authenticated client (public client): I2b not evaluable: " + codes(ck, run));
        run = login(); token(run, 1, true, code);
        check(codes(ck, run).isEmpty() && "not evaluable".equals(status(ck, "I2b")), "capture that does not record the field: I2b not evaluable, not violated");
        run = login(); token(run, 1, false, own); token(run, 2, true, other);
        check(codes(ck, run).contains("constraint:I2b") && codes(ck, run).contains("constraint:I3b"), "a later token request by another authenticated client, answered: I2b and I3b: " + codes(ck, run));
        run = login(); token(run, 1, false, own); token(run, 2, false, codePublic);
        check(!codes(ck, run).contains("constraint:I2b"), "a repeated token request without an authenticated client is not evaluated by I2b: " + codes(ck, run));

        // ---- I8/I9: the code_verifier is required when a code_challenge was bound (RFC 7636, Sections 4.5 and 4.6) ------
        String ch = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        String[] withVerifier = {"grant_type", "authorization_code", "code", "K1", "client_id", "c1", "client_secret", "redacted:s", "code_verifier.s256", ch, "code_verifier.syntax", "valid"};
        String[] wrongVerifier = {"grant_type", "authorization_code", "code", "K1", "client_id", "c1", "client_secret", "redacted:s", "code_verifier.s256", "x" + ch.substring(1), "code_verifier.syntax", "valid"};
        run = pkceLogin(ch); token(run, 1, true, withVerifier);
        check(codes(ck, run).isEmpty() && "pass".equals(status(ck, "I8")) && "pass".equals(status(ck, "I9")), "PKCE login with the matching verifier: I8 and I9 pass: " + codes(ck, run));
        run = pkceLogin(ch); token(run, 1, true, code);
        check(codes(ck, run).equals(List.of("constraint:I8", "constraint:I9")), "challenge bound, token request without code_verifier answered with tokens: I8 and I9: " + codes(ck, run));
        run = pkceLogin(ch); token(run, 1, false, code);
        check(codes(ck, run).contains("constraint:I8") && !codes(ck, run).contains("constraint:I9") && "pass".equals(status(ck, "I9")),
                "challenge bound, token request without code_verifier refused: I8 at the request, I9 passes: " + codes(ck, run));
        run = pkceLogin(ch); token(run, 1, true, wrongVerifier);
        check(codes(ck, run).equals(List.of("constraint:I8", "constraint:I9")), "wrong code_verifier answered with tokens: I8 and I9: " + codes(ck, run));
        run = login(); token(run, 1, true, code);
        check(codes(ck, run).isEmpty() && "not evaluable".equals(status(ck, "I8")) && "not evaluable".equals(status(ck, "I9")),
                "no code_challenge and no code_verifier: I8 and I9 not evaluable, not violated");
        run = login(); token(run, 1, true, withVerifier);
        check(codes(ck, run).equals(List.of("constraint:I8", "constraint:I9")), "code_verifier for a code issued without code_challenge, answered: I8 and I9 (RFC 9700, Section 4.8.2): " + codes(ck, run));
        run = pkceLogin(ch); token(run, 1, false, code); token(run, 2, true, code);
        check(codes(ck, run).contains("constraint:I8") && codes(ck, run).contains("constraint:I9"), "a repeated token request without code_verifier, answered: I8 and I9: " + codes(ck, run));

        // ---- I17: client authentication of the authorization_code request (RFC 6749, Sections 3.2.1 and 4.1.3) -----------
        Checker withClients = new Checker(with(model, "I17", "clients", List.of("c1")));
        run = login(); token(run, 1, true, code);
        check(codes(withClients, run).isEmpty() && "pass".equals(status(withClients, "I17")) && "not evaluable".equals(status(ck, "I17")),
                "client with credentials authenticates the code request: I17 passes; no client declared: not evaluable");
        run = login(); token(run, 1, true, codePublic);
        check(codes(withClients, run).equals(List.of("constraint:I17")) && codes(ck, run).isEmpty(), "code request of a client with credentials, no credential, answered with tokens: I17 only: " + codes(withClients, run));
        run = login(); token(run, 1, true, "grant_type", "authorization_code", "code", "K1", "client_id", "c1", "client_secret", "");
        check(codes(withClients, run).equals(List.of("constraint:I17")), "blank client_secret answered with tokens: I17: " + codes(withClients, run));
        run = login(); token(run, 1, false, codePublic);
        check(!codes(withClients, run).contains("constraint:I17") && "pass".equals(status(withClients, "I17")), "code request without credential refused: I17 passes: " + codes(withClients, run));
        run = login(); token(run, 1, true, codeBasic);
        check(codes(withClients, run).isEmpty(), "code request authenticated with HTTP Basic: no violation");
        run = login(); token(run, 1, true, codePublic);
        check("not evaluable".equals(status(new Checker(with(model, "I17", "clients", List.of("other"))), run, "I17")), "a client that is not declared (public client): I17 not evaluable");

        // ---- I18: the refresh token is bound to the client it was issued to (RFC 6749, Sections 6 and 10.4) ------------------
        String[] refreshOther = {"grant_type", "refresh_token", "refresh_token", "R1", "client_id", "c2", "client_secret", "redacted:t"};
        run = login(); token(run, 1, true, code); token(run, 30, true, refresh);
        check(codes(ck, run).isEmpty() && "pass".equals(status(ck, "I18")), "refresh by the client the token was issued to: I18 passes");
        run = login(); token(run, 1, true, code); token(run, 30, true, refreshOther);
        check(codes(ck, run).equals(List.of("constraint:I18")), "refresh token of c1 used by c2, answered with tokens: I18 only: " + codes(ck, run));
        run = login(); token(run, 1, true, code); token(run, 30, false, refreshOther);
        check(!codes(ck, run).contains("constraint:I18") && "pass".equals(status(ck, "I18")), "refresh token of c1 used by c2, refused: I18 passes: " + codes(ck, run));
        run = login(); token(run, 1, true, own);
        token(run, 30, true, "grant_type", "refresh_token", "refresh_token", "R1", "client_id", "c1", "Authorization", "Basic ...", "authenticated_client", "c2");
        check(codes(ck, run).contains("constraint:I18"), "refresh that names c1 in the body but authenticates as c2, answered: I18: " + codes(ck, run));
        run = login(); token(run, 1, true, code); token(run, 30, true, "grant_type", "refresh_token", "refresh_token", "R9", "client_id", "c2", "client_secret", "redacted:t");
        check(!codes(ck, run).contains("constraint:I18") && "not evaluable".equals(status(ck, "I18")), "refresh token that the capture did not see issued: I18 not evaluable");
        run = login(); token(run, 1, true, code);
        check("not evaluable".equals(status(ck, run, "I18")), "no refresh request: I18 not evaluable");

        // ---- I19: a client_assertion is used once (OIDC Core, Section 9) --------------------------------------------------
        String[] codeJwt = {"grant_type", "authorization_code", "code", "K1", "client_id", "c1", "client_assertion", "redacted:a1", "client_assertion.jti", "redacted:j1"};
        run = login(); token(run, 1, true, codeJwt);
        token(run, 30, true, "grant_type", "refresh_token", "refresh_token", "R1", "client_id", "c1", "client_assertion", "redacted:a2", "client_assertion.jti", "redacted:j2");
        check(codes(ck, run).isEmpty() && "pass".equals(status(ck, "I19")), "a new assertion for each request: I19 passes: " + codes(ck, run));
        run = login(); token(run, 1, true, codeJwt);
        token(run, 30, true, "grant_type", "refresh_token", "refresh_token", "R1", "client_id", "c1", "client_assertion", "redacted:a1", "client_assertion.jti", "redacted:j1");
        check(codes(ck, run).equals(List.of("constraint:I19")), "the assertion of the code request replayed in a refresh request, answered: I19 only: " + codes(ck, run));
        run = login(); token(run, 1, true, codeJwt);
        token(run, 30, false, "grant_type", "refresh_token", "refresh_token", "R1", "client_id", "c1", "client_assertion", "redacted:a1", "client_assertion.jti", "redacted:j1");
        check(!codes(ck, run).contains("constraint:I19") && "pass".equals(status(ck, "I19")), "replayed assertion refused: I19 passes: " + codes(ck, run));
        run = login(); token(run, 1, true, code);
        check("not evaluable".equals(status(ck, run, "I19")), "client that authenticates with a secret: I19 not evaluable");

        // ---- I20: the scope issued is within the scope granted (RFC 6749, Section 3.3; OIDC Core, Section 3.1.2.4) -------------
        Checker consented = new Checker(with(model, "I20", "values", List.of("openid", "profile")));
        run = login(); token(run, 1, true, code); put(run.get(run.size() - 1), "scope", "openid profile");
        check(codes(consented, run).isEmpty() && "pass".equals(status(consented, "I20")) && "not evaluable".equals(status(ck, run, "I20")),
                "scope issued within the consent: I20 passes; no consent declared: not evaluable");
        run = login(); token(run, 1, true, code); put(run.get(run.size() - 1), "scope", "openid profile admin");
        check(codes(consented, run).equals(List.of("constraint:I20")) && codes(ck, run).isEmpty(), "token response grants a scope outside the consent: I20 only: " + codes(consented, run));
        run = login(); token(run, 1, true, code);
        check("not evaluable".equals(status(consented, run, "I20")), "token response without scope: I20 not evaluable");

        // ---- D1: the device code is redeemed by the client it was issued to (RFC 8628, Section 3.4) -----------------------------
        if (args.length > 1) {
            Checker dv = new Checker((Map<String, Object>) Json.parse(new String(Files.readAllBytes(Paths.get(args[1])), StandardCharsets.UTF_8)));
            String dg = "urn:ietf:params:oauth:grant-type:device_code";
            String[] poll = {"grant_type", dg, "device_code", "DC1", "client_id", "d1"}, steal = {"grant_type", dg, "device_code", "DC1", "client_id", "d2"};
            run = device(); pending(run); pending(run); token(run, 20, true, poll);
            check(codes(dv, run).isEmpty() && "pass".equals(status(dv, "D1")), "device grant with two pending polls: no violation, D1 passes: " + codes(dv, run));
            run = device(); pending(run); token(run, 20, true, steal);
            check(codes(dv, run).equals(List.of("constraint:D1")), "device code of d1 redeemed by d2, answered with tokens: D1 only: " + codes(dv, run));
            run = device(); pending(run); token(run, 20, false, steal);
            check(!codes(dv, run).contains("constraint:D1") && "pass".equals(status(dv, "D1")), "device code of d1 presented by d2, refused: D1 passes: " + codes(dv, run));
            run = device(); token(run, 20, true, poll); token(run, 25, true, steal);
            check(codes(dv, run).contains("constraint:D1"), "a later request of d2 with the device code of d1, answered: D1: " + codes(dv, run));
            run = device(); token(run, 20, true, "grant_type", dg, "device_code", "DC9", "client_id", "d2");
            check(!codes(dv, run).contains("constraint:D1") && "not evaluable".equals(status(dv, "D1")), "device code that the capture did not see issued: D1 not evaluable");

            // ---- D2: the device code was issued by the authorization server (RFC 8628, Section 3.4) -----------------------
            run = device(); pending(run); token(run, 20, true, poll);
            check(codes(dv, run).isEmpty() && "pass".equals(status(dv, "D2")), "device code issued in the capture: D2 passes: " + codes(dv, run));
            run = device(); token(run, 20, true, "grant_type", dg, "device_code", "INVENTED", "client_id", "d1");
            check(codes(dv, run).equals(List.of("constraint:D2")), "an invented device code answered with tokens: D2 only: " + codes(dv, run));
            run = device(); token(run, 20, false, "grant_type", dg, "device_code", "INVENTED", "client_id", "d1");
            check(!codes(dv, run).contains("constraint:D2") && "pass".equals(status(dv, "D2")), "an invented device code refused: D2 passes: " + codes(dv, run));
            run = new ArrayList<>(); token(run, 20, true, "grant_type", dg, "device_code", "INVENTED", "client_id", "d1");
            check(codes(dv, run).contains("constraint:D2"), "an invented device code answered with tokens, no device authorization in the capture: D2: " + codes(dv, run));
            run = device(); pending(run); token(run, 20, true, steal);
            check(codes(dv, run).equals(List.of("constraint:D1")) && "pass".equals(status(dv, "D2")), "device code of d1 redeemed by d2: issued in the capture, D2 passes, D1 only: " + codes(dv, run));
            run = device();
            check("not evaluable".equals(status(dv, run, "D2")), "no device token request: D2 not evaluable");
        }

        // ---- N1, N2: the introspection endpoint requires authorization (RFC 7662, Section 2.1) ---------------------------
        if (args.length > 2) {
            Checker in = new Checker((Map<String, Object>) Json.parse(new String(Files.readAllBytes(Paths.get(args[2])), StandardCharsets.UTF_8)));
            run = new ArrayList<>();
            Map<String, Object> q = ev("IntrospectionRequest", "Client", "AS", T0, null, "token", "redacted:t1", "Authorization", "Basic ...");
            run.add(q); run.add(ev("IntrospectionResponse", "AS", "Client", T0 + 20, q, "active", "true"));
            check(codes(in, run).isEmpty() && "pass".equals(status(in, "N1")) && "pass".equals(status(in, "N2")), "introspection request with authorization, answered: N1 and N2 pass: " + codes(in, run));
            run = new ArrayList<>();
            q = ev("IntrospectionRequest", "Client", "AS", T0, null, "token", "redacted:t1");
            run.add(q); run.add(ev("IntrospectionResponse", "AS", "Client", T0 + 20, q, "active", "true"));
            check(codes(in, run).equals(List.of("constraint:N1", "constraint:N2")), "introspection request without authorization, answered: N1 and N2: " + codes(in, run));
            run = new ArrayList<>();
            q = ev("IntrospectionRequest", "Client", "AS", T0, null, "token", "redacted:t1");
            run.add(q); run.add(ev("Error", "AS", "Client", T0 + 20, q));
            check(codes(in, run).contains("constraint:N1") && !codes(in, run).contains("constraint:N2") && "pass".equals(status(in, "N2")), "introspection request without authorization, refused: N1 at the request, N2 passes: " + codes(in, run));
            run = login();
            check("not evaluable".equals(status(in, run, "N1")) && "not evaluable".equals(status(in, run, "N2")), "no introspection request: N1 and N2 not evaluable");
        }

        if (failures > 0) { System.out.println(failures + " FAILED"); System.exit(1); }
        System.out.println("ALL GRANT RULE TESTS PASSED");
    }
}
