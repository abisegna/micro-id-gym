package eu.fbk.msclogger;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * Capture back end for traffic recorded by a browser: reads an HTTP Archive (HAR) file exported from the developer
 * tools and feeds its request/response pairs to the pipeline of Phases 1 and 2, in the order in which the browser
 * started them. All messages are attributed to the listener "har", i.e., to the default source actor (the User-Agent):
 * a HAR file contains only the traffic of the browser, never the back channel.
 *
 * Usage: java -cp msc-logger-2.jar eu.fbk.msclogger.HarImport config.json capture.har
 */
public final class HarImport {
    private HarImport() { }

    @SuppressWarnings("unchecked")
    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("usage: HarImport config.json capture.har");
            System.exit(2);
        }
        Config cfg = Config.load(Paths.get(args[0]));
        Pipeline pipeline = new Pipeline(cfg);
        if (!cfg.eventLog.isEmpty()) pipeline.addSink(Sinks.eventLog(cfg, System.err));
        if (!cfg.webapp.isEmpty()) pipeline.addSink(Sinks.webApp(cfg, System.err));
        int n = 0, emitted = 0;
        for (HttpExchange x : read(new String(Files.readAllBytes(Paths.get(args[1])), StandardCharsets.UTF_8))) {
            n++;
            emitted += pipeline.process(x).size();
        }
        System.out.println("HAR entries: " + n + ", events emitted: " + emitted);
    }

    /** The exchanges of a HAR document, sorted by the time at which the browser started each request. */
    @SuppressWarnings("unchecked")
    static List<HttpExchange> read(String har) {
        Map<String, Object> root = (Map<String, Object>) Json.parse(har);
        Map<String, Object> log = (Map<String, Object>) root.get("log");
        List<Object> entries = log == null ? new ArrayList<>() : (List<Object>) log.get("entries");
        List<Object[]> timed = new ArrayList<>();
        for (Object o : entries) {
            Map<String, Object> e = (Map<String, Object>) o;
            long ts;
            try { ts = Instant.parse(String.valueOf(e.get("startedDateTime"))).toEpochMilli(); }
            catch (RuntimeException ex) { ts = 0; }
            timed.add(new Object[]{ts, e});
        }
        timed.sort((a, b) -> Long.compare((Long) a[0], (Long) b[0]));
        List<HttpExchange> out = new ArrayList<>();
        for (Object[] te : timed) {
            Map<String, Object> e = (Map<String, Object>) te[1];
            Map<String, Object> req = (Map<String, Object>) e.get("request");
            Map<String, Object> res = (Map<String, Object>) e.get("response");
            if (req == null) continue;
            String url = String.valueOf(req.get("url"));
            int scheme = url.indexOf("://");
            if (scheme < 0) continue;                       // data:, blob:, and similar
            String rest = url.substring(scheme + 3);
            int slash = rest.indexOf('/');
            String host = slash < 0 ? rest : rest.substring(0, slash);
            String target = slash < 0 ? "/" : rest.substring(slash);
            int frag = target.indexOf('#');
            if (frag >= 0) target = target.substring(0, frag);
            StringBuilder rq = new StringBuilder();
            rq.append(req.get("method")).append(' ').append(target).append(" HTTP/1.1\r\n");
            rq.append("Host: ").append(host).append("\r\n");
            appendHeaders(rq, (List<Object>) req.get("headers"));
            rq.append("\r\n");
            Map<String, Object> post = (Map<String, Object>) req.get("postData");
            if (post != null && post.get("text") != null) rq.append(post.get("text"));
            byte[] rawRes = null;
            if (res != null && number(res.get("status")) > 0) {
                StringBuilder rs = new StringBuilder();
                rs.append("HTTP/1.1 ").append(number(res.get("status"))).append(" \r\n");
                appendHeaders(rs, (List<Object>) res.get("headers"));
                rs.append("\r\n");
                Map<String, Object> content = (Map<String, Object>) res.get("content");
                if (content != null && content.get("text") != null) {
                    String text = String.valueOf(content.get("text"));
                    if ("base64".equals(content.get("encoding"))) {
                        try { text = new String(Base64.getMimeDecoder().decode(text), StandardCharsets.UTF_8); }
                        catch (IllegalArgumentException ex) { text = ""; }
                    }
                    rs.append(text);
                }
                rawRes = rs.toString().getBytes(StandardCharsets.UTF_8);
            }
            out.add(new HttpExchange("har", (Long) te[0], rq.toString().getBytes(StandardCharsets.UTF_8), rawRes, host));
        }
        return out;
    }

    /** Copies the headers, without HTTP/2 pseudo-headers, the Host header (already written), and the codings that
     *  the browser has already removed from the recorded body. */
    @SuppressWarnings("unchecked")
    private static void appendHeaders(StringBuilder sb, List<Object> headers) {
        if (headers == null) return;
        for (Object o : headers) {
            Map<String, Object> h = (Map<String, Object>) o;
            String name = String.valueOf(h.get("name"));
            String lower = name.toLowerCase(java.util.Locale.ROOT);
            if (name.startsWith(":") || lower.equals("host") || lower.equals("content-encoding")
                    || lower.equals("transfer-encoding") || lower.equals("content-length")) continue;
            sb.append(name).append(": ").append(String.valueOf(h.get("value")).replace("\r", " ").replace("\n", " ")).append("\r\n");
        }
    }

    private static int number(Object o) {
        return o instanceof Number ? ((Number) o).intValue() : 0;
    }
}
