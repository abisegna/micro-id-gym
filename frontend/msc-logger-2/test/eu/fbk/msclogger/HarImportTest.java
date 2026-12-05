package eu.fbk.msclogger;

import java.nio.file.Paths;
import java.util.List;

/** Self-contained tests of the HAR import: java -cp ... eu.fbk.msclogger.HarImportTest config/oidc-example.json */
public final class HarImportTest {
    private static int failures = 0;

    private static void check(boolean ok, String what) {
        System.out.println((ok ? "PASS " : "FAIL ") + what);
        if (!ok) failures++;
    }

    public static void main(String[] args) throws Exception {
        // two entries, listed in the wrong order; the second response is recorded as gzip but already decoded
        String har = "{\"log\":{\"entries\":["
            + "{\"startedDateTime\":\"2026-12-05T10:00:02.000Z\",\"request\":{\"method\":\"GET\",\"url\":\"http://localhost:8080/other/page#frag\","
            + "\"headers\":[{\"name\":\":authority\",\"value\":\"localhost:8080\"}]},"
            + "\"response\":{\"status\":200,\"headers\":[{\"name\":\"content-encoding\",\"value\":\"gzip\"},{\"name\":\"Content-Type\",\"value\":\"text/html\"}],"
            + "\"content\":{\"text\":\"<html>plain</html>\"}}},"
            + "{\"startedDateTime\":\"2026-12-05T10:00:01.000Z\",\"request\":{\"method\":\"GET\","
            + "\"url\":\"http://localhost:8080/authorize?response_type=code&client_id=msc-rp&redirect_uri=http%3A%2F%2Flocalhost%3A5050%2Fcb&scope=openid&state=S1&nonce=N1\","
            + "\"headers\":[{\"name\":\"Accept\",\"value\":\"text/html\"}]},"
            + "\"response\":{\"status\":302,\"headers\":[{\"name\":\"Location\",\"value\":\"http://localhost:5050/cb?state=S1&code=C1\"}],\"content\":{}}},"
            + "{\"startedDateTime\":\"2026-12-05T10:00:03.000Z\",\"request\":{\"method\":\"GET\",\"url\":\"data:text/plain,x\",\"headers\":[]},\"response\":{\"status\":200,\"headers\":[],\"content\":{}}}"
            + "]}}";
        List<HttpExchange> xs = HarImport.read(har);
        check(xs.size() == 2, "entries with an http(s) URL are imported, others are skipped");
        check(xs.get(0).path.equals("/authorize") && xs.get(1).path.equals("/other/page"), "entries are sorted by start time and fragments are removed");
        check(xs.get(0).host.equals("localhost:8080") && xs.get(0).query.contains("state=S1"), "host and query are taken from the URL");
        check(xs.get(1).responseBody.equals("<html>plain</html>"), "a body that the browser already decoded is not decoded again");
        check(xs.get(0).status == 302 && HttpExchange.header(xs.get(0).responseHeaders, "Location") != null, "status and response headers are kept");

        Config cfg = Config.load(Paths.get(args[0]));
        cfg.webapp = ""; cfg.eventLog = "";
        Pipeline p = new Pipeline(cfg);
        List<Event> ev = p.process(xs.get(0));
        check(ev.size() == 2 && ev.get(0).label.equals("AuthRequest") && ev.get(0).src.equals("User-Agent"), "an imported authorization request is labeled and attributed to the User-Agent");
        check("S1".equals(ev.get(0).metadata.get("state")[0]), "its parameters are extracted");

        System.out.println(failures == 0 ? "ALL HAR TESTS PASSED" : failures + " FAILURE(S)");
        if (failures > 0) System.exit(1);
    }
}
