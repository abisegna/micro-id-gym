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

        if (failures > 0) { System.out.println(failures + " FAILED"); System.exit(1); }
        System.out.println("ALL GRANT RULE TESTS PASSED");
    }
}
