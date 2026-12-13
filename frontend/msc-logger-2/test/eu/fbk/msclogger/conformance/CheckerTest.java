package eu.fbk.msclogger.conformance;

import eu.fbk.msclogger.Json;

import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/** Self-contained tests of the conformance checker: java -cp ... CheckerTest reference.json */
public final class CheckerTest {
    private static int failures = 0;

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

    private static Map<String, Object> loc(String value, String location) {
        Map<String, Object> m = new LinkedHashMap<>(); m.put("value", value); m.put("location", location); return m;
    }

    private static List<Map<String, Object>> conforming() {
        List<Map<String, Object>> r = new ArrayList<>();
        r.add(ev("LoginInit", "User-Agent", "Client"));
        r.add(ev("AuthRequest", "User-Agent", "AS", "response_type", "code", "query", "client_id", "msc-rp", "query",
                "redirect_uri", "http://localhost:5050/cb", "query", "scope", "openid", "query", "state", "S", "query", "nonce", "N", "query"));
        r.add(ev("Response", "AS", "User-Agent"));
        r.add(ev("AuthResponse", "AS", "User-Agent", "code", "C", "location query", "state", "S", "location query", "iss", "I", "location query"));
        r.add(ev("Callback", "User-Agent", "Client", "code", "C", "query", "state", "S", "query"));
        r.get(r.size() - 1).put("http", "GET /cb?code=C&state=S");
        r.add(ev("TokenRequest", "Client", "AS", "grant_type", "authorization_code", "body", "code", "C", "body",
                "redirect_uri", "http://localhost:5050/cb", "body", "Authorization", "Basic ...", "header"));
        r.add(ev("TokenResponse", "AS", "Client", "access_token", "A", "json body", "token_type", "Bearer", "json body",
                "id_token", "J", "json body", "Cache-Control", "no-store", "header", "Pragma", "no-cache", "header"));
        return r;
    }

    private static Set<String> codes(Checker c, List<Map<String, Object>> run) {
        Set<String> s = new TreeSet<>();
        for (Checker.Violation v : c.check(run)) s.add(v.code);
        return s;
    }

    private static void expect(Checker c, List<Map<String, Object>> run, String what, String... expected) {
        Set<String> got = codes(c, run);
        Set<String> exp = new TreeSet<>(java.util.Arrays.asList(expected));
        boolean ok = exp.contains("__any__") ? !got.isEmpty() : got.equals(exp);
        System.out.println((ok ? "PASS " : "FAIL ") + what + (ok ? "" : "  expected " + exp + " got " + got));
        if (!ok) failures++;
    }

    @SuppressWarnings("unchecked")
    private static void set(Map<String, Object> e, String field, String value) {
        ((Map<String, Object>) ((Map<String, Object>) e.get("metadata")).get(field)).put("value", value);
    }

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Exception {
        Checker c = Checker.load(Paths.get(args[0]));
        expect(c, conforming(), "conforming run has no deviation");

        List<Map<String, Object>> r = conforming(); r.remove(5);
        expect(c, r, "missing TokenRequest -> completeness", "missing:T4");

        r = conforming(); Map<String, Object> t = r.get(5); r.set(5, r.get(6)); r.set(6, t);
        expect(c, r, "TokenResponse before TokenRequest -> order", "order:T4<T5");

        r = conforming(); r.add(r.get(5));
        expect(c, r, "replayed TokenRequest -> unauthorized duplicate", "unexpected:duplicate:TokenRequest");

        r = conforming(); r.add(ev("Error", "AS", "Client"));
        expect(c, r, "Error event -> unauthorized", "unexpected:Error");

        r = conforming(); Map<String, Object> a = ev("Unclassified", "Client", "AS"); a.put("anomalous", true); r.add(a);
        expect(c, r, "anomalous event -> unauthorized", "unexpected:anomalous");

        r = conforming(); r.get(4).put("src", "AS");
        expect(c, r, "Callback with wrong sender -> unauthorized actors, Callback missing", "unexpected:actors:T3", "missing:T3");

        r = conforming(); set(r.get(4), "state", "X");
        expect(c, r, "tampered state accepted -> C3 and C7 (CSRF)", "constraint:C3", "constraint:C7");

        r = conforming(); set(r.get(4), "state", "X"); r.remove(6); r.remove(5);
        expect(c, r, "tampered state rejected -> C3 and incomplete, no C7", "constraint:C3", "missing:T4", "missing:T5");

        r = conforming(); set(r.get(1), "redirect_uri", "http://evil/cb");
        expect(c, r, "unregistered redirect_uri -> C1 and C6", "constraint:C1", "constraint:C6");

        r = conforming(); ((Map<String, Object>) r.get(5).get("metadata")).remove("Authorization");
        expect(c, r, "missing client authentication header -> field", "field:T4.Authorization");

        r = conforming(); ((Map<String, Object>) r.get(5).get("metadata")).remove("Authorization"); r.get(5).put("anomalous", true);
        r.get(5).put("anomalies", java.util.Collections.singletonList("missing header Authorization"));
        expect(c, r, "malformed TokenRequest (credentials in the body) -> matched, malformed, not missing", "malformed:T4", "field:T4.Authorization");

        r = conforming(); set(r.get(6), "token_type", "bearer");
        expect(c, r, "token_type compared case-insensitively (RFC 6749, 5.1)");

        r = conforming(); set(r.get(6), "Cache-Control", "no-cache");
        expect(c, r, "TokenResponse cacheable -> value", "value:T5.Cache-Control");

        r = conforming(); ((Map<String, Object>) r.get(6).get("metadata")).remove("Pragma");
        expect(c, r, "TokenResponse without Pragma: no-cache -> field (RFC 6749, 5.1)", "field:T5.Pragma");

        r = conforming(); ((Map<String, Object>) ((Map<String, Object>) r.get(5).get("metadata")).get("code")).put("location", "query");
        expect(c, r, "code in the query string of the token request -> location", "location:T4.code");


        r = conforming(); ((Map<String, Object>) r.get(4).get("metadata")).remove("state");
        expect(c, r, "callback without state, Client continues -> C3 (missing) and C7", "field:T3.state", "constraint:C3", "constraint:C7");

        r = conforming(); ((Map<String, Object>) r.get(4).get("metadata")).remove("state"); r.remove(6); r.remove(5);
        expect(c, r, "callback without state, Client rejects -> C3 (missing), no C7", "field:T3.state", "constraint:C3", "missing:T4", "missing:T5");

        r = conforming(); for (int k = 0; k < 4; k++) r.remove(0);
        expect(c, r, "login CSRF: callback whose state no authorization request of the capture carries, Client continues -> C3, C7, C22, C23",
                "missing:T1", "missing:T2", "constraint:C3", "constraint:C7", "constraint:C22", "constraint:C23");

        r = conforming(); for (int k = 0; k < 4; k++) r.remove(0); r.remove(2); r.remove(1);
        expect(c, r, "login CSRF rejected by the Client -> C3 and C22, no C7 or C23", "missing:T1", "missing:T2", "missing:T4", "missing:T5", "constraint:C3", "constraint:C22");

        r = conforming(); r.remove(1); r.add(1, ev("AuthRedirect", "Client", "User-Agent", "state", "S", "query"));
        r.remove(3);
        expect(c, r, "T1 and T2 lost by the capture, the redirection of the Client carries the state -> missing only, no C3",
                "missing:T1", "missing:T2");

        r = conforming(); Map<String, Object> pr = ev("PushedAuthRequest", "Client", "AS", "response_type", "code", "body", "client_id", "msc-rp", "body",
                "redirect_uri", "http://localhost:5050/cb", "body", "scope", "openid", "body", "state", "S", "body", "nonce", "N", "body");
        pr.put("exchange", "p1"); Map<String, Object> ps = ev("PushedAuthResponse", "AS", "Client", "request_uri", "urn:R", "json body");
        ps.put("inResponseTo", "p1"); r.add(1, pr); r.add(2, ps);
        r.set(3, ev("AuthRequest", "User-Agent", "AS", "client_id", "msc-rp", "query", "request_uri", "urn:R", "query"));
        r.get(3).put("anomalous", true); r.get(3).put("anomalies", java.util.Arrays.asList("missing parameter response_type", "missing parameter redirect_uri"));
        expect(c, r, "pushed authorization request (RFC 9126): parameters taken from the pushed request -> no deviation");

        List<Map<String, Object>> r2 = new ArrayList<>(r); set(r2.get(6), "state", "X");
        expect(c, r2, "pushed authorization request, tampered state accepted -> C3 and C7", "constraint:C3", "constraint:C7");

        r = conforming(); Map<String, Object> pg = ev("Unclassified", "Client", "User-Agent", "error", "not found", "json body");
        pg.put("anomalous", true); pg.put("anomalies", java.util.Arrays.asList("endpoint not in the Endpoint List: localhost:5050/"));
        r.add(pg);
        expect(c, r, "page of the Client outside the Endpoint List with an unregistered error value -> ignored");

        r = conforming(); pg = ev("Unclassified", "Client", "User-Agent", "error", "access_denied", "query");
        pg.put("anomalous", true); pg.put("anomalies", java.util.Arrays.asList("endpoint not in the Endpoint List: localhost:5050/x"));
        r.add(pg);
        expect(c, r, "message outside the Endpoint List with a registered error code -> unexpected", "unexpected:anomalous");

        r = conforming(); ((Map<String, Object>) r.get(1).get("metadata")).put("response_mode", loc("form_post", "query"));
        r.set(3, ev("AuthResponse", "AS", "User-Agent", "code", "C", "html form", "state", "S", "html form"));
        expect(c, r, "form_post response mode requested: code and state in the hidden form of T2 -> no deviation");

        r = conforming(); r.set(3, ev("AuthResponse", "AS", "User-Agent", "code", "C", "html form", "state", "S", "html form"));
        expect(c, r, "code and state in a form without response_mode=form_post -> location", "location:T2.code", "location:T2.state");

        r = conforming(); set(r.get(4), "state", "X");
        String msg = "";
        for (Checker.Violation v : c.check(r)) msg += v.message + "\n";
        boolean ok = msg.contains("expected T3.state = T1.state; observed T3.state = 'X', T1.state = 'S'") && msg.contains("expected no T4 in a run in which C3 is violated; observed T4");
        System.out.println((ok ? "PASS " : "FAIL ") + "messages state what was expected and what was observed" + (ok ? "" : "\n" + msg));
        if (!ok) failures++;

        r = conforming(); List<Map<String, Object>> second = conforming();
        for (Map<String, Object> e : second) for (String f : new String[]{"state", "code"})
            if (((Map<String, Object>) e.get("metadata")).containsKey(f)) set(e, f, f.equals("state") ? "S2" : "C2");
        r.addAll(second);
        expect(c, r, "two consecutive logins -> two sessions, no deviation");
        boolean two = c.sessions == 2;
        System.out.println((two ? "PASS " : "FAIL ") + "two consecutive logins split into two sessions");
        if (!two) failures++;

        r = conforming(); r.add(2, r.get(1));
        expect(c, r, "reloaded authorization request (same values, before the response) -> retry, no deviation");

        r = conforming(); second = conforming();
        for (Map<String, Object> e : second) for (String f : new String[]{"state", "code"})
            if (((Map<String, Object>) e.get("metadata")).containsKey(f)) set(e, f, f.equals("state") ? "S2" : "C2");
        r.get(5).put("exchange", "a4"); r.get(6).put("inResponseTo", "a4"); second.get(5).put("exchange", "b4"); second.get(6).put("inResponseTo", "b4");
        List<Map<String, Object>> mixed = new ArrayList<>();
        for (int i = 0; i < r.size(); i++) { mixed.add(r.get(i)); mixed.add(second.get(i)); }
        expect(c, mixed, "two interleaved logins, token responses linked to their requests -> no deviation");


        r = conforming(); second = conforming();
        for (Map<String, Object> e : second) for (String f : new String[]{"state", "code"})
            if (((Map<String, Object>) e.get("metadata")).containsKey(f)) set(e, f, f.equals("state") ? "S2" : "C2");
        ((Map<String, Object>) second.get(4).get("metadata")).remove("state"); ((Map<String, Object>) second.get(4).get("metadata")).remove("code");
        r.get(5).put("exchange", "a4"); r.get(6).put("inResponseTo", "a4"); second.get(5).put("exchange", "b4"); second.get(6).put("inResponseTo", "b4");
        mixed = new ArrayList<>();
        for (int i = 0; i < r.size(); i++) { mixed.add(r.get(i)); mixed.add(second.get(i)); }
        expect(c, mixed, "callback without correlators between two open sessions -> unbound, not attributed, no missing T3", "unbound:Callback");
        boolean unb = c.assignment.get(9) == 0;
        System.out.println((unb ? "PASS " : "FAIL ") + "unbound callback has no session in the assignment");
        if (!unb) failures++;

        r = conforming();
        Map<String, Object> home = ev("Unclassified", "User-Agent", "Client");
        home.put("anomalous", true); home.put("anomalies", List.of("endpoint not in the Endpoint List: localhost:5050/"));
        r.add(0, home);
        expect(c, r, "page of the Client outside the protocol, no correlator -> no deviation");
        r = conforming();
        Map<String, Object> leak = ev("Unclassified", "User-Agent", "Client", "code", "C", "query");
        leak.put("anomalous", true); leak.put("anomalies", List.of("endpoint not in the Endpoint List: localhost:5050/other"));
        r.add(5, leak);
        expect(c, r, "endpoint outside the list carrying a code -> still reported", "unexpected:anomalous");
        r = conforming();
        Map<String, Object> get = ev("Unclassified", "Client", "AS");
        get.put("anomalous", true); get.put("anomalies", List.of("unexpected method GET (expected [POST])"));
        r.add(5, get);
        expect(c, r, "protocol endpoint with a wrong method -> still reported", "unexpected:anomalous");

        // authorization request edited in the browser: state the Client never issued (its redirection is captured)
        r = conforming();
        r.add(0, ev("AuthRedirect", "Client", "User-Agent", "state", "S", "location query"));
        Map<String, Object> edited = ev("AuthRequest", "User-Agent", "AS", "response_type", "code", "query", "client_id", "msc-rp", "query",
                "redirect_uri", "http://localhost:5050/cb", "query", "scope", "openid", "query", "state", "S2", "query", "nonce", "N", "query");
        r.add(3, edited);
        for (Map<String, Object> e : r) {
            String l = String.valueOf(e.get("label"));
            if ((l.equals("AuthResponse") || l.equals("Callback")) && e != edited) set(e, "state", "S2");
        }
        expect(c, r, "state edited in the authorization request, Client continues -> one session, C2, C3, C7",
                "constraint:C2", "constraint:C3", "constraint:C7", "unexpected:duplicate:AuthRequest");
        r = conforming();
        r.add(0, ev("AuthRedirect", "Client", "User-Agent", "state", "S", "location query"));
        edited = ev("AuthRequest", "User-Agent", "AS", "response_type", "code", "query", "client_id", "msc-rp", "query",
                "redirect_uri", "http://localhost:5050/other", "query", "scope", "openid", "query", "state", "S", "query");
        r.add(3, edited);
        expect(c, r, "redirect_uri and nonce changed in a repeated authorization request -> C1 and field on the repetition",
                "constraint:C1", "field:T1.nonce", "unexpected:duplicate:AuthRequest");
        r = conforming();
        Map<String, Object> cb2 = ev("Callback", "User-Agent", "Client", "code", "C", "query", "state", "X", "query");
        r.add(cb2);
        r.add(ev("TokenRequest", "Client", "AS", "grant_type", "authorization_code", "body", "code", "C", "body",
                "redirect_uri", "http://localhost:5050/cb", "body", "Authorization", "Basic ...", "header"));
        expect(c, r, "callback repeated with another state, Client sends a token request after it -> C3 and C7",
                "constraint:C3", "constraint:C7", "unexpected:duplicate:Callback", "unexpected:duplicate:TokenRequest");
        r = conforming();
        r.add(ev("Callback", "User-Agent", "Client", "code", "C", "query", "state", "S", "query"));
        expect(c, r, "callback repeated with the same values -> duplicate only", "unexpected:duplicate:Callback");

        r = conforming();
        Map<String, Object> reload = ev("AuthRequest", "User-Agent", "AS", "response_type", "code", "query", "client_id", "msc-rp", "query",
                "redirect_uri", "http://localhost:5050/cb", "query", "scope", "openid", "query", "state", "S", "query", "nonce", "N", "query",
                "Cache-Control", "max-age=0", "header");
        r.add(2, reload);
        expect(c, r, "reloaded authorization request with an added Cache-Control header -> retry, no deviation");
        r = conforming();
        Map<String, Object> rescoped = ev("AuthRequest", "User-Agent", "AS", "response_type", "code", "query", "client_id", "msc-rp", "query",
                "redirect_uri", "http://localhost:5050/cb", "query", "scope", "openid email", "query", "state", "S", "query", "nonce", "N", "query");
        r.add(2, rescoped);
        expect(c, r, "repeated authorization request with another scope -> duplicate", "unexpected:duplicate:AuthRequest");

        // ---- revision after the evaluations with legitimate variants and unmodified Clients ----
        r = new ArrayList<>();
        r.add(ev("AuthRequest", "User-Agent", "AS", "response_type", "code", "query", "client_id", "msc-rp", "query",
                "redirect_uri", "http://localhost:5050/cb", "query", "scope", "openid", "query", "state", "S0", "query", "nonce", "N0", "query"));
        r.add(ev("Response", "AS", "User-Agent"));
        r.addAll(conforming());
        r.get(7).put("exchange", "x7"); r.get(8).put("inResponseTo", "x7");   // the link written by the logger
        expect(c, r, "second authorization request with another state, redirections of the Client not captured -> still reported",
                "missing:T2", "missing:T3", "missing:T4", "missing:T5");
        // the redirections of the Client that issue the two states
        r.add(0, ev("AuthRedirect", "Client", "User-Agent", "state", "S0", "location query"));
        r.add(4, ev("AuthRedirect", "Client", "User-Agent", "state", "S", "location query"));
        expect(c, r, "attempt abandoned after the authorization request, then a complete login -> no deviation");
        expect(c, r.subList(0, 3), "a single session with the authorization request only -> still incomplete",
                "missing:T2", "missing:T3", "missing:T4", "missing:T5");
        r = new ArrayList<>(r); r.remove(r.size() - 1);
        expect(c, r, "abandoned attempt, then a login without token response -> the second is still incomplete", "missing:T5");

        r = conforming();
        Map<String, Object> rreq = ev("TokenRequest", "Client", "AS", "grant_type", "refresh_token", "body", "refresh_token", "R", "body",
                "Authorization", "Basic ...", "header");
        rreq.put("exchange", "x9"); rreq.put("anomalous", true); rreq.put("anomalies", java.util.List.of("missing parameter code"));
        Map<String, Object> rres = ev("TokenResponse", "AS", "Client", "access_token", "A2", "json body", "token_type", "Bearer", "json body",
                "Cache-Control", "no-store", "header", "Pragma", "no-cache", "header");
        rres.put("inResponseTo", "x9");
        r.add(rreq); r.add(rres);
        expect(c, r, "refresh token grant after the token response -> no deviation");
        rres.put("label", "Error");
        expect(c, r, "refresh token grant answered with an error -> reported", "unexpected:Error");
        rres.put("label", "TokenResponse"); set(rres, "Cache-Control", "public");
        expect(c, r, "response to the refresh token grant that may be cached -> reported", "unexpected:duplicate:TokenResponse", "value:T5.Cache-Control", "field:T5.id_token");
        set(rres, "Cache-Control", "no-store");
        rreq.put("src", "User-Agent");
        expect(c, r.subList(0, 8), "refresh token grant sent by the browser -> reported", "__any__");
        rreq.put("src", "Client");
        ((Map<String, Object>) rreq.get("metadata")).remove("Authorization");
        expect(c, r.subList(0, 8), "refresh token grant without client authentication -> reported", "__any__");
        rreq = ev("TokenRequest", "Client", "AS", "grant_type", "refresh_token", "body", "refresh_token", "R", "body",
                "Authorization", "Basic ...", "header");
        rreq.put("exchange", "x9"); rreq.put("anomalous", true); rreq.put("anomalies", java.util.List.of("missing parameter code"));
        r = conforming(); r.set(5, rreq); r.remove(6);
        expect(c, r, "refresh token grant in place of the token request -> still reported",
                "constraint:C5", "constraint:C6", "field:T4.code", "field:T4.redirect_uri", "malformed:T4", "missing:T5", "value:T4.grant_type");

        r = conforming();
        ((Map<String, Object>) r.get(1).get("metadata")).remove("state");
        ((Map<String, Object>) r.get(3).get("metadata")).remove("state");
        expect(c, r, "callback with a state although the authorization request had none, Client continues -> C3 and C7",
                "constraint:C3", "constraint:C7", "field:T1.state", "field:T2.state");
        ((Map<String, Object>) r.get(4).get("metadata")).remove("state");
        expect(c, r, "no state in the whole run -> missing fields only", "field:T1.state", "field:T2.state", "field:T3.state");
        r = conforming();
        ((Map<String, Object>) r.get(4).get("metadata")).remove("code");
        set(r.get(5), "code", "");
        expect(c, r, "callback without code, token request with an empty code -> C5 not added",
                "constraint:C4", "field:T3.code");

        // ---- M6: mix-up, the callback arrives at another redirect_uri (RFC 9700, Section 4.4) ----------------------
        r = conforming(); r.get(4).put("http", "GET /cb-other?code=C&state=S");
        expect(c, r, "callback at another redirect_uri, Client continues -> C20 and C21", "constraint:C20", "constraint:C21");
        r.remove(6); r.remove(5);
        expect(c, r, "callback at another redirect_uri, Client stops -> C20 only", "constraint:C20", "missing:T4", "missing:T5");
        r = conforming(); r.get(4).put("http", "POST /cb");
        expect(c, r, "callback posted to the redirect_uri path (form_post) -> no deviation");

        // ---- M9: a callback that answers no flow of this browser ---------------------------------------------------
        r = new ArrayList<>();
        Map<String, Object> cb = ev("Callback", "User-Agent", "Client", "profile", "{\"id\":1}", "query"); cb.put("http", "GET /cb?profile=x");
        r.add(cb);
        r.add(ev("Response", "Client", "User-Agent", "access_token", "JWT", "location fragment"));
        expect(c, r, "callback with no flow, Client returns a token -> C22 and C23",
                "constraint:C22", "constraint:C23", "field:T3.code", "field:T3.state", "missing:T1", "missing:T2", "missing:T4", "missing:T5");
        r.remove(1);
        expect(c, r, "callback with no flow, Client rejects it -> C22 only",
                "constraint:C22", "field:T3.code", "field:T3.state", "missing:T1", "missing:T2", "missing:T4", "missing:T5");
        r = conforming(); r.remove(1); r.remove(1); r.remove(1);
        r.add(0, ev("Request", "User-Agent", "AS"));
        expect(c, r, "authorization request lost from the capture, login page of the AS seen -> no C22",
                "missing:T1", "missing:T2", "constraint:C3", "constraint:C7");

        if (args.length > 1) {
            // ---- M8 (strict profile): no access after an ID Token whose email is not verified (OIDC Core 5.1) ------
            Checker ca = Checker.load(Paths.get(args[1]));
            r = conforming();
            set(r.get(1), "redirect_uri", "http://localhost:5050/complete/oidc-kc/"); set(r.get(5), "redirect_uri", "http://localhost:5050/complete/oidc-kc/");
            r.get(4).put("http", "GET /complete/oidc-kc/?code=C&state=S");
            ((Map<String, Object>) r.get(6).get("metadata")).put("id_token.nonce", loc("N", "id token"));
            ((Map<String, Object>) r.get(6).get("metadata")).put("id_token.email", loc("alice@example.org", "id token"));
            ((Map<String, Object>) r.get(6).get("metadata")).put("id_token.email_verified", loc("true", "id token"));
            r.add(ev("AppAccess", "User-Agent", "Client"));
            expect(ca, r, "verified email, access -> no deviation");
            set(r.get(6), "id_token.email_verified", "false");
            expect(ca, r, "unverified email, access -> C24 and C25", "constraint:C24", "constraint:C25");
            ((Map<String, Object>) r.get(6).get("metadata")).remove("id_token.email");
            ((Map<String, Object>) r.get(6).get("metadata")).remove("id_token.email_verified");
            expect(ca, r, "no email in the ID Token -> no deviation");
            // ---- C40, C41: no login on a token response without access_token (RFC 6749, Section 5.1; OIDC Core 3.1.3.5) ----
            Map<String, Object> ok5 = r.get(6);
            Map<String, Object> err5 = ev("TokenResponse", "AS", "Client", "error", "invalid_grant", "json body", "Cache-Control", "no-store", "header", "Pragma", "no-cache", "header");
            r.set(6, err5);
            Set<String> got = codes(ca, r);
            boolean both = got.contains("constraint:C40") && got.contains("constraint:C41");
            System.out.println((both ? "PASS " : "FAIL ") + "token response with error and no access_token, access -> C40 and C41: " + got);
            if (!both) failures++;
            r.remove(7);
            got = codes(ca, r);
            boolean only = got.contains("constraint:C40") && !got.contains("constraint:C41");
            System.out.println((only ? "PASS " : "FAIL ") + "the same token response, no access -> C40 only, C41 passes: " + got);
            if (!only) failures++;
            r.set(6, ok5);
        }
        if (args.length > 2) {
            // ---- M6/M7 for SAML: Issuer of the IdP that received the AuthnRequest; trusted signature -------------------
            Checker s = Checker.load(Paths.get(args[2]));
            String kc = "http://localhost:8080/realms/msc-study", fp = "7cab04aa0b0563d9bbc684a917d41653792163534738a9dbd1da80330c7b42a8";
            List<Map<String, Object>> sr = new ArrayList<>();
            sr.add(ev("AuthnRequest", "User-Agent", "IdP", "SAMLRequest", "x", "query", "SAMLMessage", "AuthnRequest", "query SAMLRequest",
                    "ID", "R1", "query SAMLRequest", "Issuer", "sp", "query SAMLRequest", "AssertionConsumerServiceURL", "http://localhost:5060/acs", "query SAMLRequest",
                    "Destination", kc + "/protocol/saml", "query SAMLRequest", "RelayState", "RS", "query"));
            String[] resp = {"SAMLResponse", "y", "html form", "SAMLMessage", "Response", "html form SAMLResponse", "ID", "P1", "html form SAMLResponse",
                    "InResponseTo", "R1", "html form SAMLResponse", "Destination", "http://localhost:5060/acs", "html form SAMLResponse",
                    "StatusCode", "Success", "html form SAMLResponse", "Assertion", "present", "html form SAMLResponse", "Audience", "sp", "html form SAMLResponse",
                    "Recipient", "http://localhost:5060/acs", "html form SAMLResponse", "ResponseSignature", "present", "html form SAMLResponse",
                    "RelayState", "RS", "html form", "Issuer", kc, "html form SAMLResponse", "SignatureAnalysis", "done", "html form SAMLResponse",
                    "AssertionCount", "1", "html form SAMLResponse", "ResponseSignatureStatus", "valid", "html form SAMLResponse",
                    "ResponseSignatureCovers", "root", "html form SAMLResponse", "ResponseSignatureSigner", fp, "html form SAMLResponse"};
            sr.add(ev("SAMLResponse", "IdP", "User-Agent", resp));
            Map<String, Object> acs = ev("ACS", "User-Agent", "SP", resp);
            for (Object f : ((Map<String, Object>) acs.get("metadata")).values()) ((Map<String, Object>) f).put("location", "body");
            sr.add(acs);
            sr.add(ev("AppAccess", "User-Agent", "SP"));
            expect(s, sr, "SAML conforming login with a trusted signature -> no deviation");
            set(acs, "ResponseSignatureStatus", "invalid");
            expect(s, sr, "SAML Response with an invalid signature accepted -> S22 and S23", "constraint:S22", "constraint:S23");
            set(acs, "ResponseSignatureStatus", "valid"); set(acs, "ResponseSignatureSigner", "0000");
            expect(s, sr, "SAML Response signed by an untrusted certificate accepted -> S22 and S23", "constraint:S22", "constraint:S23");
            set(acs, "ResponseSignatureSigner", fp); set(acs, "AssertionCount", "2");
            expect(s, sr, "SAML Response with two assertions (wrapping) accepted -> S22 and S23", "constraint:S22", "constraint:S23");
            // single-Assertion signature wrapping (passport-wsfed-saml2 CVE-2017-16897): the Response holds one
            // Assertion, validly signed by a trusted certificate, but identity content lies outside that Assertion
            Map<String, Object> smeta = (Map<String, Object>) acs.get("metadata");
            set(acs, "AssertionCount", "1");
            smeta.remove("ResponseSignatureStatus"); smeta.remove("ResponseSignatureCovers"); smeta.remove("ResponseSignatureSigner");
            smeta.put("AssertionSignatureStatus", loc("valid", "body"));
            smeta.put("AssertionSignatureCovers", loc("assertion", "body"));
            smeta.put("AssertionSignatureSigner", loc(fp, "body"));
            smeta.put("IdentityOutsideSignature", loc("0", "body"));
            expect(s, sr, "SAML Assertion signed by a trusted certificate, nothing outside it -> no deviation");
            set(acs, "IdentityOutsideSignature", "2");
            expect(s, sr, "SAML signature wrapping: identity outside the signed Assertion accepted -> S22 and S23", "constraint:S22", "constraint:S23");
            smeta.remove("AssertionSignatureStatus"); smeta.remove("AssertionSignatureCovers");
            smeta.remove("AssertionSignatureSigner"); smeta.remove("IdentityOutsideSignature");
            smeta.put("ResponseSignatureStatus", loc("valid", "body"));
            smeta.put("ResponseSignatureCovers", loc("root", "body"));
            smeta.put("ResponseSignatureSigner", loc(fp, "body"));
            set(acs, "AssertionCount", "2");
            set(acs, "AssertionCount", "1"); set(acs, "Issuer", "http://idp-b");
            expect(s, sr, "SAML Response of another IdP accepted -> S20, S21, S22, S23", "constraint:S20", "constraint:S21", "constraint:S22", "constraint:S23");
            set(acs, "Issuer", kc); ((Map<String, Object>) acs.get("metadata")).remove("SignatureAnalysis");
            expect(s, sr, "SAML capture without signature analysis -> S22 not evaluable, no deviation");

            // ---- S27-S32: validity, bearer confirmation, detached signature of the HTTP-Redirect binding ---------------
            smeta.put("SignatureAnalysis", loc("done", "body"));
            smeta.put("AssertionTime", loc("valid", "body")); smeta.put("SubjectConfirmationMethod", loc("bearer", "body"));
            expect(s, sr, "SAML valid bearer Assertion -> no deviation");
            set(acs, "AssertionTime", "expired");
            expect(s, sr, "SAML expired Assertion accepted -> S27 and S28", "constraint:S27", "constraint:S28");
            Map<String, Object> app = sr.remove(3);
            expect(s, sr, "SAML expired Assertion refused (no access) -> S27 only", "constraint:S27", "missing:T4");
            sr.add(app); set(acs, "AssertionTime", "valid"); set(acs, "SubjectConfirmationMethod", "holder-of-key");
            expect(s, sr, "SAML holder-of-key Assertion accepted -> S29 and S30", "constraint:S29", "constraint:S30");
            set(acs, "SubjectConfirmationMethod", "none");
            expect(s, sr, "SAML Assertion without SubjectConfirmation accepted -> S29 and S30", "constraint:S29", "constraint:S30");
            smeta.remove("AssertionTime"); smeta.remove("SubjectConfirmationMethod");
            expect(s, sr, "SAML capture without the two fields (encrypted Assertion, earlier capture) -> not evaluable, no deviation");
            for (Object f : smeta.values()) if ("body".equals(((Map<String, Object>) f).get("location"))) ((Map<String, Object>) f).put("location", "query");
            smeta.put("SAMLBinding", loc("HTTP-Redirect", "query")); smeta.put("RedirectSignature", loc("present", "query"));
            expect(s, sr, "SAML Response by HTTP-Redirect with its detached signature -> only the delivery in the query is reported", "location:T3.SAMLResponse");
            set(acs, "RedirectSignature", "absent"); set(acs, "ResponseSignatureStatus", "invalid");
            expect(s, sr, "SAML Response by HTTP-Redirect without Signature accepted -> S22, S23, S31, S32", "constraint:S22", "constraint:S23", "constraint:S31", "constraint:S32", "location:T3.SAMLResponse");
            sr.remove(3);
            expect(s, sr, "SAML Response by HTTP-Redirect without Signature refused -> S22 and S31, no S23 or S32", "constraint:S22", "constraint:S31", "location:T3.SAMLResponse", "missing:T4");
        }

        if (args.length > 3) {
            // ---- SAML 1.1 Browser/POST profile: the Response itself must be signed (Q1/Q2), served account (Q5) ----
            String shipped = new String(java.nio.file.Files.readAllBytes(Paths.get(args[3])), java.nio.charset.StandardCharsets.UTF_8);
            String fitted = shipped.replace("\"trustedSigners\": {}", "\"trustedSigners\": {\"idp1\": [\"aa11\"]}");   // deployment value
            if (fitted.equals(shipped)) { System.out.println("FAIL the SAML 1.1 model has no empty trustedSigners to fit"); failures++; }
            java.nio.file.Path tmp = java.nio.file.Files.createTempFile("saml1", ".json");
            java.nio.file.Files.write(tmp, fitted.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            Checker q = Checker.load(tmp);
            java.nio.file.Files.delete(tmp);
            List<Map<String, Object>> r1 = new ArrayList<>();
            Map<String, Object> acs1 = ev("ACS", "User-Agent", "SP", "SAMLResponse", "y", "body", "SAMLMessage", "Response", "body SAMLResponse",
                    "SAMLVersion", "1.x", "body SAMLResponse", "ID", "R1", "body SAMLResponse", "Recipient", "http://sp/acs", "body SAMLResponse",
                    "Issuer", "idp1", "body SAMLResponse", "SignatureAnalysis", "done", "body SAMLResponse", "AssertionCount", "2", "body SAMLResponse",
                    "ResponseSignatureStatus", "valid", "body SAMLResponse", "ResponseSignatureCovers", "root", "body SAMLResponse",
                    "ResponseSignatureSigner", "aa11", "body SAMLResponse", "IdentityOutsideSignature", "0", "body SAMLResponse",
                    "AssertionSignatureStatus", "valid", "body SAMLResponse", "AssertionSignatureCovers", "assertion", "body SAMLResponse",
                    "AssertionSignatureSigner", "aa11", "body SAMLResponse");
            r1.add(acs1);
            r1.add(ev("AppAccess", "User-Agent", "SP"));
            expect(q, r1, "SAML 1.1 signed Response with two Assertions, trusted signer -> no deviation");
            set(acs1, "ResponseSignatureStatus", "invalid");
            expect(q, r1, "SAML 1.1 Response with an invalid signature accepted (a signed Assertion does not count) -> Q1 and Q2", "constraint:Q1", "constraint:Q2");
            set(acs1, "ResponseSignatureStatus", "valid"); set(acs1, "ResponseSignatureCovers", "other");
            expect(q, r1, "SAML 1.1 Response whose signature covers another element accepted -> Q1 and Q2", "constraint:Q1", "constraint:Q2");
            set(acs1, "ResponseSignatureCovers", "root"); set(acs1, "ResponseSignatureSigner", "ffff");
            expect(q, r1, "SAML 1.1 Response signed by an untrusted certificate accepted -> Q1 and Q2", "constraint:Q1", "constraint:Q2");
            r1.remove(1);
            expect(q, r1, "SAML 1.1 Response without a trusted signature refused -> Q1 only", "constraint:Q1", "missing:T2");
        }

        System.out.println(failures == 0 ? "ALL CHECKER TESTS PASSED" : failures + " CHECKER TEST(S) FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }
}
