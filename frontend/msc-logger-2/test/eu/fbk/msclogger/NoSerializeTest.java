package eu.fbk.msclogger;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CyclicBarrier;

/**
 * Tests of the opt-in non-serialized proxy mode of {@link StandaloneProxy} ("--no-serialize").
 *   java -cp ... eu.fbk.msclogger.NoSerializeTest config/oidc-example.json basePort
 * Uses three loopback ports: basePort (a stub token endpoint), basePort+1 (a proxy in the default mode) and
 * basePort+2 (a proxy in the non-serialized mode). The pipeline of each proxy has a slow sink, which stands for the
 * time the logging step takes; the stub holds a request for a short time, or until a second one is in flight.
 *   default mode: two concurrent token requests reach the stub one at a time (the behaviour before the option);
 *   non-serialized mode: both are in flight at the stub together; the events are the same, in the order seen.
 */
public final class NoSerializeTest {
    private static int failures = 0;
    private static final int SINK_MS = 400;     // time taken by the logging of one event
    private static final int HOLD_MS = 150;     // time the stub holds a request waiting for a concurrent one

    private static void check(boolean ok, String what) {
        System.out.println((ok ? "PASS " : "FAIL ") + what);
        if (!ok) failures++;
    }

    // ---- stub token endpoint ---------------------------------------------------------------------------------
    private static final Object gate = new Object();
    private static int inFlight = 0, maxInFlight = 0, served = 0;

    private static void stub(int port) throws Exception {
        ServerSocket ss = new ServerSocket(port, 50, InetAddress.getLoopbackAddress());
        Thread t = new Thread(() -> {
            while (true) {
                try {
                    Socket s = ss.accept();
                    new Thread(() -> serve(s)).start();
                } catch (Exception e) { return; }
            }
        });
        t.setDaemon(true);
        t.start();
    }

    private static void serve(Socket socket) {
        try (Socket s = socket) {
            InputStream in = s.getInputStream();
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            int ch;
            while ((ch = in.read()) != -1) {
                head.write(ch);
                if (head.toString("ISO-8859-1").endsWith("\r\n\r\n")) break;
            }
            int len = 0;
            for (String l : head.toString("ISO-8859-1").split("\r\n"))
                if (l.toLowerCase().startsWith("content-length:")) len = Integer.parseInt(l.substring(15).trim());
            in.readNBytes(len);
            synchronized (gate) {
                inFlight++;
                maxInFlight = Math.max(maxInFlight, inFlight);
                gate.notifyAll();
                long end = System.currentTimeMillis() + HOLD_MS;
                while (maxInFlight < 2 && System.currentTimeMillis() < end) gate.wait(Math.max(1, end - System.currentTimeMillis()));
            }
            String body = "{\"access_token\":\"AT\",\"token_type\":\"Bearer\"}";
            s.getOutputStream().write(("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + body.length()
                    + "\r\nConnection: close\r\n\r\n" + body).getBytes(StandardCharsets.ISO_8859_1));
            s.getOutputStream().flush();
            synchronized (gate) { inFlight--; served++; }
        } catch (Exception e) {
            System.err.println("stub: " + e);
        }
    }

    private static void reset() { synchronized (gate) { inFlight = 0; maxInFlight = 0; served = 0; } }

    // ---- proxies ---------------------------------------------------------------------------------------------
    private static List<Map<String, Object>> proxy(String configFile, int stubPort, int port, boolean serialize) throws Exception {
        Config cfg = Config.load(Paths.get(configFile));
        cfg.webapp = ""; cfg.eventLog = "";
        cfg.listeners.clear();
        cfg.listeners.put(String.valueOf(port), "Client");
        for (Config.Endpoint e : cfg.endpoints) if (e.actor.equals("AS")) e.host = "localhost:" + stubPort;
        List<Map<String, Object>> events = Collections.synchronizedList(new ArrayList<>());
        Pipeline p = new Pipeline(cfg).addSink(e -> {
            try { Thread.sleep(SINK_MS); } catch (InterruptedException ignored) { }
            events.add(e.toMap());
        });
        StandaloneProxy.start(cfg, p, serialize);
        return events;
    }

    /** One token request through the proxy at proxyPort; returns true if the response carries the token. */
    private static boolean tokenRequest(int proxyPort, int stubPort, CyclicBarrier barrier) throws Exception {
        String body = "grant_type=authorization_code&code=C1&redirect_uri=http%3A%2F%2Flocalhost%3A5050%2Fcb&client_id=msc-rp";
        byte[] req = ("POST http://localhost:" + stubPort + "/token HTTP/1.1\r\nHost: localhost:" + stubPort
                + "\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: " + body.length()
                + "\r\nConnection: close\r\n\r\n" + body).getBytes(StandardCharsets.ISO_8859_1);
        try (Socket s = new Socket(InetAddress.getLoopbackAddress(), proxyPort)) {
            s.setSoTimeout(30000);
            if (barrier != null) barrier.await();
            s.getOutputStream().write(req);
            s.getOutputStream().flush();
            return new String(s.getInputStream().readAllBytes(), StandardCharsets.ISO_8859_1).contains("\"access_token\"");
        }
    }

    private static int burst(int proxyPort, int stubPort) throws Exception {
        CyclicBarrier barrier = new CyclicBarrier(2);
        int[] ok = {0};
        List<Thread> ts = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            Thread t = new Thread(() -> {
                try { if (tokenRequest(proxyPort, stubPort, barrier)) synchronized (ok) { ok[0]++; } }
                catch (Exception e) { System.err.println("client: " + e); }
            });
            ts.add(t);
            t.start();
        }
        for (Thread t : ts) t.join();
        return ok[0];
    }

    private static void await(List<Map<String, Object>> events, int n) throws Exception {
        long end = System.currentTimeMillis() + 20000;
        while (events.size() < n && System.currentTimeMillis() < end) Thread.sleep(20);
    }

    /** The event without the values that differ from run to run and from pipeline to pipeline (identifiers, time,
     *  and the tags of the redacted values, which are keyed per pipeline). */
    private static String norm(Map<String, Object> e) {
        Map<String, Object> m = new TreeMap<>(e);
        for (String k : new String[]{"id", "timestamp", "exchange", "inResponseTo"}) if (m.containsKey(k)) m.put(k, "*");
        return Json.write(m).replaceAll("redacted:[0-9a-f]{16}", "redacted:*");
    }

    private static List<String> norm(List<Map<String, Object>> events, int from, int to, boolean sort) {
        List<String> out = new ArrayList<>();
        for (int i = from; i < to; i++) out.add(norm(events.get(i)));
        if (sort) Collections.sort(out);
        return out;
    }

    /** Every response event follows the request event of its exchange. */
    private static boolean paired(List<Map<String, Object>> events) {
        List<Object> open = new ArrayList<>();
        int responses = 0;
        for (Map<String, Object> e : new ArrayList<>(events)) {
            if (e.get("exchange") != null) open.add(e.get("exchange"));
            if (e.get("inResponseTo") != null) { responses++; if (!open.remove(e.get("inResponseTo"))) return false; }
        }
        return open.isEmpty() && responses * 2 == events.size();
    }

    private static String labels(List<Map<String, Object>> events, int from, int to) {
        StringBuilder b = new StringBuilder();
        for (int i = from; i < to; i++) b.append(events.get(i).get("label")).append(' ');
        return b.toString().trim();
    }

    public static void main(String[] args) throws Exception {
        int base = Integer.parseInt(args[1]);
        stub(base);
        List<Map<String, Object>> def = proxy(args[0], base, base + 1, true);
        List<Map<String, Object>> non = proxy(args[0], base, base + 2, false);

        // ---- one exchange: the two modes record the same events in the same order ------------------------------
        check(tokenRequest(base + 1, base, null), "default mode: a token request is relayed");
        await(def, 2);
        check(tokenRequest(base + 2, base, null), "non-serialized mode: a token request is relayed");
        await(non, 2);
        check(def.size() == 2 && labels(def, 0, 2).equals("TokenRequest TokenResponse") && paired(def),
                "default mode: one request event and one response event, linked");
        check(non.size() == 2 && norm(non, 0, 2, false).equals(norm(def, 0, 2, false)),
                "non-serialized mode: the same events with the same fields (schema unchanged)");
        check(def.get(0).keySet().equals(non.get(0).keySet()) && def.get(1).keySet().equals(non.get(1).keySet()),
                "non-serialized mode: the same event keys in the same order");

        // ---- default mode: two concurrent requests reach the server one at a time ----------------------------------
        reset();
        int ok = burst(base + 1, base);
        await(def, 6);
        check(ok == 2 && served == 2, "default mode: both concurrent requests are relayed and answered");
        check(maxInFlight == 1, "default mode: the two requests reach the server one at a time (in flight together: " + maxInFlight + ")");
        check(def.size() == 6 && paired(def), "default mode: four more events, each response after its request");

        // ---- non-serialized mode: both are in flight at the server together -------------------------------------
        reset();
        ok = burst(base + 2, base);
        check(ok == 2 && served == 2, "non-serialized mode: both concurrent requests are relayed and answered");
        check(maxInFlight == 2, "non-serialized mode: the two requests are in flight at the server together (in flight together: " + maxInFlight + ")");
        await(non, 6);
        check(non.size() == 6 && paired(non), "non-serialized mode: every exchange is still recorded, each response after its request");
        check(non.size() == 6 && labels(non, 2, 6).equals("TokenRequest TokenRequest TokenResponse TokenResponse"),
                "non-serialized mode: the events are recorded in the order in which the proxy saw the messages");
        check(non.size() == 6 && def.size() == 6 && norm(non, 2, 6, true).equals(norm(def, 2, 6, true)),
                "the two modes record the same four events for the burst (schema and content, order aside)");

        System.out.println(failures == 0 ? "ALL TESTS PASSED" : failures + " TEST(S) FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }
}
