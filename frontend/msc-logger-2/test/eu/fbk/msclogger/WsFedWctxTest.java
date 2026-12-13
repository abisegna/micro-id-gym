package eu.fbk.msclogger;

import eu.fbk.msclogger.conformance.Checker;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Tests of the wctx round-trip of WS-Federation (requirements W8 and W9 of config/reference-wsfed-sso.json): the Logger records
 * the wctx parameter of the sign-in request (query string, T1), of the sign-in response form (T2) and of the posted
 * response (T3); the Checker compares T3.wctx with T1.wctx.
 * java -cp ... eu.fbk.msclogger.WsFedWctxTest config/reference-wsfed-sso.json workdir
 */
public final class WsFedWctxTest {
    private static int failures = 0;

    private static void check(boolean ok, String what) {
        System.out.println((ok ? "PASS " : "FAIL ") + what);
        if (!ok) failures++;
    }

    private static byte[] b(String s) { return s.replace("\n", "\r\n").getBytes(StandardCharsets.ISO_8859_1); }

    static final String CONFIG = "{\"protocol\":\"WSFED\",\"sessionId\":\"w8\",\"webapp\":\"\",\"eventLog\":\"\",\"defaultSource\":\"User-Agent\","
            + "\"listeners\":{\"9610\":\"User-Agent\"},\"redact\":[\"wresult\"],"
            + "\"endpoints\":[{\"actor\":\"IdP\",\"host\":\"localhost:9630\",\"path\":\"/wsfed\",\"methods\":[\"GET\"]},"
            + "{\"actor\":\"SP\",\"host\":\"localhost:9620\",\"path\":\"/login\",\"methods\":[\"GET\"]},"
            + "{\"actor\":\"SP\",\"host\":\"localhost:9620\",\"path\":\"/acs\",\"methods\":[\"POST\"],\"contentTypes\":[\"application/x-www-form-urlencoded\"]},"
            + "{\"actor\":\"SP\",\"host\":\"localhost:9620\",\"path\":\"/app\",\"methods\":[\"GET\"]}],"
            + "\"labels\":[{\"label\":\"LoginInit\",\"generic\":\"Request\",\"path\":\"/login\"},"
            + "{\"label\":\"WsfedRequest\",\"generic\":\"Request\",\"path\":\"/wsfed\",\"mandatoryParams\":[\"wtrealm\",\"wreply\"]},"
            + "{\"label\":\"WsfedResponse\",\"generic\":\"Response\",\"path\":\"/wsfed\",\"requiredParams\":[\"wresult\"]},"
            + "{\"label\":\"WsfedACS\",\"generic\":\"Request\",\"path\":\"/acs\",\"mandatoryParams\":[\"wresult\"]},"
            + "{\"label\":\"AppAccess\",\"generic\":\"Request\",\"path\":\"/app\"}],"
            + "\"metadata\":[\"wa\",\"wtrealm\",\"wctx\",\"wreply\",\"wresult\",\"SAMLMessage\",\"Issuer\",\"Audience\",\"SignedSubjectNameID\",\"username\"]}";

    private static String v(Event e, String f) { return e.metadata.get(f) == null ? null : e.metadata.get(f)[0]; }
    private static String loc(Event e, String f) { return e.metadata.get(f) == null ? null : e.metadata.get(f)[1]; }

    /** A login: the RP redirects to the IdP (wctx sent or not), the IdP answers with the auto-POST form, the browser posts it. */
    private static List<Event> login(Path work, String sent, String form, String posted, String tag) throws Exception {
        Path cfgFile = work.resolve("wctx-config.json");
        Files.write(cfgFile, CONFIG.getBytes(StandardCharsets.UTF_8));
        Config cfg = Config.load(cfgFile);
        cfg.webapp = ""; cfg.eventLog = "";
        Pipeline p = new Pipeline(cfg);
        List<Event> all = new ArrayList<>();
        int n = 1;
        all.addAll(p.process(new HttpExchange("9610", n++, b("GET /login HTTP/1.1\nHost: localhost:9620\n\n"),
                b("HTTP/1.1 302 Found\nLocation: http://localhost:9630/wsfed?wa=wsignin1.0&wtrealm=urn%3Asp&wreply=http%3A%2F%2Flocalhost%3A9620%2Facs"
                        + (sent == null ? "" : "&wctx=" + sent) + "\nContent-Length: 0\n\n"), "localhost:9620")));
        all.addAll(p.process(new HttpExchange("9610", n++, b("GET /wsfed?wa=wsignin1.0&wtrealm=urn%3Asp&wreply=http%3A%2F%2Flocalhost%3A9620%2Facs"
                        + (sent == null ? "" : "&wctx=" + sent) + " HTTP/1.1\nHost: localhost:9630\n\n"),
                b("HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html><body><form method=\"POST\" action=\"http://localhost:9620/acs\">"
                        + "<input type=\"hidden\" name=\"wa\" value=\"wsignin1.0\"/><input type=\"hidden\" name=\"wresult\" value=\"x\"/>"
                        + (form == null ? "" : "<input type=\"hidden\" name=\"wctx\" value=\"" + form + "\"/>") + "</form></body></html>"), "localhost:9630")));
        String body = "wa=wsignin1.0&wresult=x" + (posted == null ? "" : "&wctx=" + posted);
        all.addAll(p.process(new HttpExchange("9610", n++, b("POST /acs HTTP/1.1\nHost: localhost:9620\nContent-Type: application/x-www-form-urlencoded\nContent-Length: "
                        + body.length() + "\n\n" + body),
                b("HTTP/1.1 302 Found\nLocation: /app\nContent-Length: 0\n\n"), "localhost:9620")));
        all.addAll(p.process(new HttpExchange("9610", n++, b("GET /app HTTP/1.1\nHost: localhost:9620\n\n"),
                b("HTTP/1.1 200 OK\nContent-Type: text/plain\n\nhello"), "localhost:9620")));
        return all;
    }

    private static String status(Checker c, List<Event> events, String id) {
        List<Map<String, Object>> run = new ArrayList<>();
        for (Event e : events) run.add(e.toMap());
        c.check(run);
        for (Map<String, Object> ev : c.evaluations) if (id.equals(ev.get("id"))) return String.valueOf(ev.get("status"));
        return "absent";
    }

    private static String w8(Checker c, List<Event> events) { return status(c, events, "W8"); }

    private static String run(Path model, Path work, String sent, String form, String posted) throws Exception {
        return w8(Checker.load(model), login(work, sent, form, posted, "x"));
    }

    public static void main(String[] args) throws Exception {
        Path model = Paths.get(args[0]), work = Paths.get(args[1]);
        List<Event> ev = login(work, "ctx-1", "ctx-1", "ctx-1", "a");
        Event t1 = null, t2 = null, t3 = null;
        for (Event e : ev) {
            if ("WsfedRequest".equals(e.label)) t1 = e;
            if ("WsfedResponse".equals(e.label)) t2 = e;
            if ("WsfedACS".equals(e.label)) t3 = e;
        }
        check(t1 != null && t2 != null && t3 != null, "the three WS-Federation messages are labeled");
        check(t1 != null && "ctx-1".equals(v(t1, "wctx")) && "query".equals(loc(t1, "wctx")), "wctx of the sign-in request recorded from the query string (T1)");
        check(t2 != null && "ctx-1".equals(v(t2, "wctx")) && "html form".equals(loc(t2, "wctx")), "wctx of the sign-in response form recorded (T2)");
        check(t3 != null && "ctx-1".equals(v(t3, "wctx")) && "body".equals(loc(t3, "wctx")), "wctx of the posted response recorded (T3)");
        ev = login(work, null, null, null, "b");
        for (Event e : ev) if ("WsfedRequest".equals(e.label)) t1 = e;
        check(t1 != null && !t1.metadata.containsKey("wctx"), "no wctx sent: nothing recorded for T1");

        check("pass".equals(run(model, work, "ctx-1", "ctx-1", "ctx-1")), "W8: the response returns the wctx of the request -> pass");
        check("fail".equals(run(model, work, "ctx-1", "ctx-1", "ctx-other")), "W8: the posted response carries another wctx (login CSRF) -> fail");
        check("not evaluable".equals(run(model, work, null, null, null)), "W8: the RP sent no wctx and the response has none -> not evaluable, not violated");
        check("not evaluable".equals(run(model, work, null, "", "")), "W8: the RP sent no wctx and the response has an empty one -> not evaluable, not violated");
        check("fail".equals(run(model, work, null, "ctx-9", "ctx-9")), "W8: the RP sent no wctx and the response carries one -> fail");
        check("not evaluable".equals(run(model, work, "ctx-1", "ctx-1", null)), "W8: wctx missing from the posted response -> not evaluable (optional, as S26)");
        // login CSRF without a sign-in of the victim: the capture holds only the posted response and the access
        Path cfgFile = work.resolve("wctx-config.json");
        Config cfg = Config.load(cfgFile);
        cfg.webapp = ""; cfg.eventLog = "";
        Pipeline p = new Pipeline(cfg);
        List<Event> csrf = new ArrayList<>();
        String body = "wa=wsignin1.0&wresult=x&wctx=ctx-attacker";
        csrf.addAll(p.process(new HttpExchange("9610", 1, b("POST /acs HTTP/1.1\nHost: localhost:9620\nContent-Type: application/x-www-form-urlencoded\nContent-Length: "
                + body.length() + "\n\n" + body), b("HTTP/1.1 302 Found\nLocation: /app\nContent-Length: 0\n\n"), "localhost:9620")));
        List<Event> rejected = new ArrayList<>(csrf);
        csrf.addAll(p.process(new HttpExchange("9610", 2, b("GET /app HTTP/1.1\nHost: localhost:9620\n\n"),
                b("HTTP/1.1 200 OK\nContent-Type: text/plain\n\nhello"), "localhost:9620")));
        Checker c = Checker.load(model);
        check("fail".equals(status(c, csrf, "W8")) && "fail".equals(status(c, csrf, "W9")),
                "W8, W9: a response with a wctx that no sign-in request of the capture carries, then the application is served -> both fail");
        check("fail".equals(status(c, rejected, "W8")) && "pass".equals(status(c, rejected, "W9")),
                "W8, W9: the same response, no access to the application -> W8 fails, W9 passes");
        check("pass".equals(status(c, login(work, "ctx-1", "ctx-1", "ctx-1", "c"), "W9")), "W9: passes when W8 holds");
        check("fail".equals(status(c, login(work, "ctx-1", "ctx-1", "ctx-other", "d"), "W9")), "W9: the application is served after a response with another wctx -> fail");
        System.out.println(failures == 0 ? "ALL WSFED WCTX TESTS PASSED" : failures + " WSFED WCTX FAILURE(S)");
        if (failures > 0) System.exit(1);
    }
}
