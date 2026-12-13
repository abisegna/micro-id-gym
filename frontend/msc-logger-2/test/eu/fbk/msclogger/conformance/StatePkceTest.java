package eu.fbk.msclogger.conformance;

import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Tests of the PKCE requirements C32 and C33 of config/reference-oidc-code-confidential-extended.json and of the
 * state binding C3 / C26 of config/reference-oidc-code-confidential-nonce-appaccess.json on a capture that holds only
 * the victim's browser (login CSRF: the callback answers no sign-in of this browser).
 * java -cp ... eu.fbk.msclogger.conformance.StatePkceTest extended.json nonce-appaccess.json
 */
public final class StatePkceTest {
    private static int failures = 0;

    private static void check(boolean ok, String what) {
        System.out.println((ok ? "PASS " : "FAIL ") + what);
        if (!ok) failures++;
    }

    private static Map<String, Object> ev(String label, String src, String dst, String... md) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("label", label); e.put("src", src); e.put("dst", dst); e.put("anomalous", false);
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i + 2 < md.length + 1; i += 3) {
            Map<String, Object> f = new LinkedHashMap<>();
            f.put("value", md[i + 1]); f.put("location", md[i + 2]);
            m.put(md[i], f);
        }
        e.put("metadata", m);
        return e;
    }

    /** A code flow; challenge / verifier (its S256 value) null = not sent; granted = the AS returns the tokens. */
    private static List<Map<String, Object>> pkce(String challenge, String verifierS256, boolean granted) {
        List<Map<String, Object>> r = new ArrayList<>();
        List<String> t1 = new ArrayList<>(List.of("response_type", "code", "query", "client_id", "app", "query",
                "redirect_uri", "http://localhost:5050/cb", "query", "scope", "openid", "query", "state", "S", "query", "nonce", "N", "query"));
        if (challenge != null) t1.addAll(List.of("code_challenge", challenge, "query", "code_challenge_method", "S256", "query"));
        r.add(ev("AuthRequest", "User-Agent", "AS", t1.toArray(new String[0])));
        r.add(ev("AuthResponse", "AS", "User-Agent", "code", "C", "location query", "state", "S", "location query"));
        r.add(ev("Callback", "User-Agent", "Client", "code", "C", "query", "state", "S", "query"));
        List<String> t4 = new ArrayList<>(List.of("grant_type", "authorization_code", "body", "code", "C", "body",
                "redirect_uri", "http://localhost:5050/cb", "body"));
        if (verifierS256 != null) t4.addAll(List.of("code_verifier", "redacted", "body", "code_verifier.s256", verifierS256, "body"));
        r.add(ev("TokenRequest", "Client", "AS", t4.toArray(new String[0])));
        if (granted) r.add(ev("TokenResponse", "AS", "Client", "access_token", "A", "json body", "token_type", "Bearer", "json body"));
        else r.add(ev("Error", "AS", "Client", "error", "invalid_grant", "json body"));
        return r;
    }

    /** The victim's browser only: a callback (state null = none), and, if served, the access to the application. */
    private static List<Map<String, Object>> csrf(String state, boolean redeemed, boolean served) {
        List<Map<String, Object>> r = new ArrayList<>();
        r.add(state == null ? ev("Callback", "User-Agent", "Client", "code", "C", "query")
                : ev("Callback", "User-Agent", "Client", "code", "C", "query", "state", state, "query"));
        if (redeemed) {
            r.add(ev("TokenRequest", "Client", "AS", "grant_type", "authorization_code", "body", "code", "C", "body"));
            r.add(ev("TokenResponse", "AS", "Client", "access_token", "A", "json body", "token_type", "Bearer", "json body"));
        }
        if (served) r.add(ev("AppAccess", "User-Agent", "Client"));
        return r;
    }

    private static String status(Checker c, List<Map<String, Object>> run, String id) {
        c.check(run);
        for (Map<String, Object> e : c.evaluations) if (id.equals(e.get("id"))) return String.valueOf(e.get("status"));
        return "absent";
    }

    private static boolean reported(Checker c, List<Map<String, Object>> run, String code) {
        for (Checker.Violation v : c.check(run)) if (v.code.equals(code)) return true;
        return false;
    }

    public static void main(String[] args) throws Exception {
        Checker x = Checker.load(Paths.get(args[0]));
        check("pass".equals(status(x, pkce("H", "H", true), "C32")), "C32: code_challenge sent -> pass");
        check("fail".equals(status(x, pkce(null, null, true), "C32")), "C32: no code_challenge in the authorization request -> fail");
        check(reported(x, pkce(null, null, true), "constraint:C32") && reported(x, pkce(null, null, true), "field:T1.code_challenge"),
                "C32: reported together with the missing required field of T1");
        check(!reported(x, pkce("H", "H", true), "constraint:C32") && !reported(x, pkce("H", "H", true), "field:T1.code_challenge"),
                "C32: neither is reported when the challenge is sent");
        check("not evaluable".equals(status(x, pkce(null, null, true), "C14")) && "not evaluable".equals(status(x, pkce(null, null, true), "C33")),
                "C14, C33: no challenge and no verifier -> not evaluable (the violation is C32)");
        check("pass".equals(status(x, pkce("H", "H", true), "C14")) && "pass".equals(status(x, pkce("H", "H", true), "C33")),
                "C14, C33: the verifier matches the challenge -> pass");
        check("fail".equals(status(x, pkce("H", null, false), "C14")) && "pass".equals(status(x, pkce("H", null, false), "C33")),
                "C14, C33: token request without verifier, refused by the AS -> C14 fails, C33 passes");
        check("fail".equals(status(x, pkce("H", null, true), "C14")) && "fail".equals(status(x, pkce("H", null, true), "C33")),
                "C14, C33: token request without verifier, tokens returned -> both fail");
        check("fail".equals(status(x, pkce("H", "other", true), "C33")), "C33: tokens returned for a verifier that does not match -> fail");
        check("pass".equals(status(x, pkce("H", "other", false), "C33")), "C33: a verifier that does not match, refused -> pass");

        Checker a = Checker.load(Paths.get(args[1]));
        check("fail".equals(status(a, csrf("/", true, true), "C3")) && "fail".equals(status(a, csrf("/", true, true), "C26")),
                "C3, C26: callback with a state that no sign-in of the capture carries, then the application is served -> both fail");
        check("fail".equals(status(a, csrf("/", true, false), "C3")) && "pass".equals(status(a, csrf("/", true, false), "C26")),
                "C3, C26: the same callback, code redeemed but no access to the application -> C3 fails, C26 passes");
        check("fail".equals(status(a, csrf("/", false, false), "C3")) && "pass".equals(status(a, csrf("/", false, false), "C26")),
                "C3, C26: the same callback, rejected at once -> C3 fails, C26 passes");
        check("not evaluable".equals(status(a, csrf(null, true, true), "C3")) && "not evaluable".equals(status(a, csrf(null, true, true), "C26")),
                "C3, C26: no state in the callback and no authorization request -> not evaluable");
        List<Map<String, Object>> ok = pkce(null, null, true);
        ok.add(ev("AppAccess", "User-Agent", "Client"));
        check("pass".equals(status(a, ok, "C3")) && "pass".equals(status(a, ok, "C26")), "C3, C26: the callback returns the state of the sign-in -> pass");
        System.out.println(failures == 0 ? "ALL STATE AND PKCE TESTS PASSED" : failures + " STATE AND PKCE FAILURE(S)");
        if (failures > 0) System.exit(1);
    }
}
