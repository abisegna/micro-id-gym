package eu.fbk.msclogger;

import eu.fbk.msclogger.conformance.Checker;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Tests of the HTTP/2 capture: the HPACK decoder on the examples of RFC 7541, Appendix C, and a gRPC-style exchange
 * relayed between a client and a server on loopback sockets (ephemeral ports), recorded and checked with the model
 * of the token presentation: java -cp ... eu.fbk.msclogger.Http2Test config.json model.json workdir
 */
public final class Http2Test {
    private static int failures = 0;

    private static void check(boolean ok, String what) {
        System.out.println((ok ? "PASS " : "FAIL ") + what);
        if (!ok) failures++;
    }

    private static byte[] hex(String s) {
        s = s.replace(" ", "");
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return b;
    }

    private static String show(List<String[]> fs) {
        StringBuilder b = new StringBuilder();
        for (String[] f : fs) b.append(f[0]).append('=').append(f[1]).append('|');
        return b.toString();
    }

    private static String u(String s) { return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8)); }
    private static String v(Event e, String f) { return e.metadata.get(f) == null ? null : e.metadata.get(f)[0]; }

    private static List<String> codes(Checker c, List<Event> events) {
        List<Map<String, Object>> run = new ArrayList<>();
        for (Event e : events) run.add(e.toMap());
        List<String> out = new ArrayList<>();
        for (Checker.Violation x : c.check(run)) if (!out.contains(x.code)) out.add(x.code);
        Collections.sort(out);
        return out;
    }

    private static String status(Checker c, String id) {
        for (Map<String, Object> ev : c.evaluations) if (id.equals(ev.get("id"))) return String.valueOf(ev.get("status"));
        return null;
    }

    // ---- a minimal HTTP/2 writer for the two test endpoints (field lines as literals, RFC 7541, Section 6.2) -------
    private static void frame(OutputStream o, int type, int flags, int stream, byte[] p) throws Exception {
        o.write(new byte[]{(byte) (p.length >> 16), (byte) (p.length >> 8), (byte) p.length, (byte) type, (byte) flags,
                (byte) (stream >> 24), (byte) (stream >> 16), (byte) (stream >> 8), (byte) stream});
        o.write(p);
        o.flush();
    }

    private static void literal(ByteArrayOutputStream b, int first, String name, String value) {
        b.write(first);                              // 0x00: without indexing; 0x40: with incremental indexing
        str(b, name);
        str(b, value);
    }

    private static void str(ByteArrayOutputStream b, String s) {
        byte[] x = s.getBytes(StandardCharsets.ISO_8859_1);
        if (x.length < 127) b.write(x.length);
        else {                                       // integer with a 7-bit prefix (RFC 7541, Section 5.1)
            b.write(127);
            int r = x.length - 127;
            while (r >= 128) { b.write((r & 0x7f) | 0x80); r >>= 7; }
            b.write(r);
        }
        b.write(x, 0, x.length);
    }

    /** Reads one frame: {type, flags, stream} and the payload in out[0]; null at the end of the stream. */
    private static int[] read(InputStream in, byte[][] out) throws Exception {
        byte[] h = in.readNBytes(9);
        if (h.length < 9) return null;
        int len = ((h[0] & 0xff) << 16) | ((h[1] & 0xff) << 8) | (h[2] & 0xff);
        out[0] = in.readNBytes(len);
        return new int[]{h[3] & 0xff, h[4] & 0xff, ((h[5] & 0x7f) << 24) | ((h[6] & 0xff) << 16) | ((h[7] & 0xff) << 8) | (h[8] & 0xff)};
    }

    public static void main(String[] args) throws Exception {
        Path work = Paths.get(args[2]);

        // ---- HPACK: RFC 7541, Appendix C.4 (requests with Huffman coding, one dynamic table for the three) -------
        Http2.Hpack req = new Http2.Hpack();
        check(show(req.decode(hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff")))
                .equals(":method=GET|:scheme=http|:path=/|:authority=www.example.com|"), "HPACK C.4.1: first request");
        check(show(req.decode(hex("8286 84be 5886 a8eb 1064 9cbf")))
                .equals(":method=GET|:scheme=http|:path=/|:authority=www.example.com|cache-control=no-cache|"), "HPACK C.4.2: second request, dynamic table entry 62");
        check(show(req.decode(hex("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf")))
                .equals(":method=GET|:scheme=https|:path=/index.html|:authority=www.example.com|custom-key=custom-value|"), "HPACK C.4.3: third request");
        // ---- HPACK: RFC 7541, Appendix C.6 (responses with Huffman coding, table of 256 octets: evictions) --------
        Http2.Hpack res = new Http2.Hpack();
        res.decode(new byte[]{0x3f, (byte) 0xe1, 0x01});          // dynamic table size update to 256 (Section 6.3)
        check(show(res.decode(hex("4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3")))
                .equals(":status=302|cache-control=private|date=Mon, 21 Oct 2013 20:13:21 GMT|location=https://www.example.com|"), "HPACK C.6.1: first response");
        check(show(res.decode(hex("4883 640e ffc1 c0bf")))
                .equals(":status=307|cache-control=private|date=Mon, 21 Oct 2013 20:13:21 GMT|location=https://www.example.com|"), "HPACK C.6.2: second response, one eviction");
        check(show(res.decode(hex("88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07")))
                .equals(":status=200|cache-control=private|date=Mon, 21 Oct 2013 20:13:22 GMT|location=https://www.example.com|content-encoding=gzip|set-cookie=foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1|"),
                "HPACK C.6.3: third response, several evictions");
        boolean refused = false;
        try { new Http2.Hpack().decode(hex("be")); } catch (java.io.IOException e) { refused = true; }
        check(refused, "HPACK: an index outside the tables is an error, not a field");

        // ---- a gRPC-style exchange through the relay ---------------------------------------------------------------
        Config cfg = Config.load(Paths.get(args[0]));
        cfg.webapp = ""; cfg.eventLog = "";
        Config.Endpoint rs = new Config.Endpoint();
        rs.actor = "RS"; rs.host = "localhost:6649"; rs.path = "*";
        cfg.endpoints.add(rs);
        cfg.metadata.add("grpc-status");
        cfg.presentedTokens = new PresentedToken();
        cfg.presentedTokens.bearer = true;
        cfg.presentedTokens.actors.add("RS");
        List<Event> events = Collections.synchronizedList(new ArrayList<>());
        Pipeline p = new Pipeline(cfg).addSink(events::add);
        long now = System.currentTimeMillis() / 1000;
        String foreign = u("{\"alg\":\"RS256\",\"typ\":\"JWT\"}") + "." + u("{\"iss\":\"http://idp\",\"aud\":\"other\",\"sub\":\"u1\",\"exp\":" + (now + 300) + ",\"iat\":" + now + "}") + ".c2lnbmF0dXJl";
        String own = u("{\"alg\":\"RS256\",\"typ\":\"JWT\"}") + "." + u("{\"iss\":\"http://idp\",\"aud\":[\"rp\",\"account\"],\"sub\":\"u1\",\"exp\":" + (now + 300) + ",\"iat\":" + now + "}") + ".c2lnbmF0dXJl";

        // The server answers every stream when the request ends: stream 1 with grpc-status 0 (header section, DATA,
        // trailer section), the others with a trailers-only response carrying grpc-status 16 (UNAUTHENTICATED).
        ServerSocket server = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
        List<String> serverSaw = Collections.synchronizedList(new ArrayList<>());
        Thread st = new Thread(() -> {
            try (Socket s = server.accept()) {
                InputStream in = s.getInputStream();
                OutputStream out = s.getOutputStream();
                serverSaw.add(new String(in.readNBytes(24), StandardCharsets.ISO_8859_1));
                frame(out, 0x4, 0, 0, new byte[0]);                         // SETTINGS
                byte[][] pl = new byte[1][];
                int[] f;
                while ((f = read(in, pl)) != null) {
                    boolean endStream = (f[0] == 0x0 || f[0] == 0x1) && (f[1] & 0x1) != 0;
                    if (!endStream) continue;
                    serverSaw.add("request " + f[2] + " ended, events so far " + events.size());
                    ByteArrayOutputStream h = new ByteArrayOutputStream();
                    h.write(0x88);                                           // :status 200 (static table, index 8)
                    literal(h, 0x40, "content-type", "application/grpc");
                    if (f[2] == 1) {
                        frame(out, 0x1, 0x4, f[2], h.toByteArray());
                        frame(out, 0x0, 0, f[2], new byte[]{0, 0, 0, 0, 2, 0x08, 0x01});
                        ByteArrayOutputStream t = new ByteArrayOutputStream();
                        literal(t, 0x00, "grpc-status", "0");
                        frame(out, 0x1, 0x5, f[2], t.toByteArray());
                    } else {
                        literal(h, 0x00, "grpc-status", "16");
                        literal(h, 0x00, "grpc-message", "forbidden audience");
                        frame(out, 0x1, 0x5, f[2], h.toByteArray());
                    }
                }
            } catch (Exception e) {
                serverSaw.add("server error " + e);
            }
        });
        st.start();
        ServerSocket listener = new ServerSocket(0, 5, InetAddress.getLoopbackAddress());
        Thread relay = new Thread(() -> {
            try (Socket c = listener.accept(); Socket up = new Socket(InetAddress.getLoopbackAddress(), server.getLocalPort())) {
                InputStream in = c.getInputStream();
                byte[] head = new byte[18];
                in.readNBytes(head, 0, 18);
                if (!Http2.isPrefaceHead(head)) throw new IllegalStateException("no preface");
                in.readNBytes(6);
                Http2.relay(in, c.getOutputStream(), up.getInputStream(), up.getOutputStream(), new Http2.Session("8081", "localhost:6649", false, p));
            } catch (Exception e) {
                serverSaw.add("relay error " + e);
            }
        });
        relay.start();
        List<String> clientSaw = new ArrayList<>();
        try (Socket c = new Socket(InetAddress.getLoopbackAddress(), listener.getLocalPort())) {
            OutputStream out = c.getOutputStream();
            InputStream in = c.getInputStream();
            out.write(Http2.PREFACE);
            frame(out, 0x4, 0, 0, new byte[0]);
            // stream 1: the audience of the party; field block split into HEADERS and CONTINUATION, padded DATA
            ByteArrayOutputStream h = new ByteArrayOutputStream();
            h.write(0x83); h.write(0x86);                                    // :method POST, :scheme http
            literal(h, 0x40, ":path", "/io.oxia.proto.v1.OxiaClient/Write");
            literal(h, 0x40, ":authority", "127.0.0.1:" + listener.getLocalPort());
            literal(h, 0x40, "content-type", "application/grpc");
            byte[] first = h.toByteArray();
            ByteArrayOutputStream h2 = new ByteArrayOutputStream();
            literal(h2, 0x10, "authorization", "Bearer " + own);            // never indexed
            frame(out, 0x1, 0, 1, first);
            frame(out, 0x9, 0x4, 1, h2.toByteArray());
            frame(out, 0x0, 0x9, 1, new byte[]{3, 0, 0, 0, 0, 2, 0x0a, 0x00, 0, 0, 0});   // PADDED | END_STREAM, 3 octets of padding
            byte[][] pl = new byte[1][];
            int[] f;
            int ended = 0;
            while (ended < 1 && (f = read(in, pl)) != null) {                // the first exchange ends before the second starts
                clientSaw.add(f[0] + ":" + f[2] + ":" + pl[0].length);
                if ((f[0] == 0x0 || f[0] == 0x1) && (f[1] & 0x1) != 0) ended++;
            }
            // stream 3: a foreign audience; the field block uses the dynamic table left by stream 1 (indices 64, 63, 62)
            ByteArrayOutputStream g = new ByteArrayOutputStream();
            g.write(0x83); g.write(0x86); g.write(0xc0); g.write(0xbf); g.write(0xbe);
            literal(g, 0x10, "authorization", "Bearer " + foreign);
            frame(out, 0x1, 0x5, 3, g.toByteArray());
            while (ended < 2 && (f = read(in, pl)) != null) {
                clientSaw.add(f[0] + ":" + f[2] + ":" + pl[0].length);
                if ((f[0] == 0x0 || f[0] == 0x1) && (f[1] & 0x1) != 0) ended++;
            }
        }
        relay.join(5000);
        st.join(5000);
        server.close();
        listener.close();
        check(serverSaw.size() == 3 && serverSaw.get(0).equals(new String(Http2.PREFACE, StandardCharsets.ISO_8859_1)), "the server receives the connection preface and both requests: " + serverSaw);
        check(serverSaw.size() == 3 && serverSaw.get(1).equals("request 1 ended, events so far 1") && serverSaw.get(2).equals("request 3 ended, events so far 3"),
                "a request is logged before its last frame is forwarded");
        check(clientSaw.contains("0:1:7") && clientSaw.contains("1:3:" + clientSaw.get(clientSaw.size() - 1).split(":")[2]), "the client receives the frames of both responses unchanged: " + clientSaw);
        check(events.size() == 4, "two requests and two responses recorded: " + events.size());
        if (events.size() == 4) {
            Event r1 = events.get(0), s1 = events.get(1), r3 = events.get(2), s3 = events.get(3);
            check("POST /io.oxia.proto.v1.OxiaClient/Write".equals(r1.httpSummary) && "RS".equals(r1.dst) && "User-Agent".equals(r1.src), "the gRPC method is the path of a POST to the upstream actor: " + r1.httpSummary);
            check("bearer".equals(v(r1, "presented_token.via")) && "jwt".equals(v(r1, "presented_token.format")) && "rp,account".equals(v(r1, "presented_token.aud")), "the bearer of the authorization metadata is a presentation (CONTINUATION frame)");
            check("other".equals(v(r3, "presented_token.aud")) && "POST /io.oxia.proto.v1.OxiaClient/Write".equals(r3.httpSummary), "second stream decoded with the dynamic table of the connection");
            check(r1.exchange != null && r1.exchange.equals(s1.inResponseTo) && r3.exchange.equals(s3.inResponseTo), "each response refers to its request");
            check("200".equals(s1.httpSummary) && "0".equals(v(s1, "grpc-status")) && "Response".equals(s1.genericLabel), "trailer section recorded: grpc-status 0");
            check("200".equals(s3.httpSummary) && "16".equals(v(s3, "grpc-status")), "trailers-only response recorded: grpc-status 16 with HTTP status 200");
            check(r1.body.length() == 7 && s1.body.length() == 7, "DATA frames are the body, without the padding: " + r1.body.length() + ", " + s1.body.length());
            String all = Json.write(r1.toMap()) + Json.write(r3.toMap());
            check(!all.contains(own) && !all.contains(foreign) && r3.headers.stream().noneMatch(x -> x[1].contains(foreign)), "the presented tokens are not recorded");

            // ---- the Checker: a gRPC response with a non-zero grpc-status is a denial ("deniedValues") ------------
            String shipped = new String(Files.readAllBytes(Paths.get(args[1])), StandardCharsets.UTF_8);
            String forRs = shipped.replace("\"to\": \"Client\"", "\"to\": \"RS\"");
            Path m1 = work.resolve("http2-model-status-only.json"), m2 = work.resolve("http2-model-grpc.json");
            Files.write(m1, forRs.getBytes(StandardCharsets.UTF_8));
            Files.write(m2, forRs.replace("\"servedStatus\": \"2\\\\d\\\\d\",", "\"servedStatus\": \"2\\\\d\\\\d\", \"deniedValues\": {\"grpc-status\": \"[1-9]\\\\d*\"},").getBytes(StandardCharsets.UTF_8));
            check(!new String(Files.readAllBytes(m2), StandardCharsets.UTF_8).equals(forRs), "model with deniedValues written");
            Checker statusOnly = Checker.load(m1), grpc = Checker.load(m2);
            List<Event> refusedRun = List.of(r3, s3), servedRun = List.of(r1, s1);
            check(codes(grpc, servedRun).isEmpty() && "pass".equals(status(grpc, "R1")), "own audience served: no violation: " + codes(grpc, servedRun));
            check(codes(grpc, refusedRun).equals(List.of("constraint:R1")) && "pass".equals(status(grpc, "R6")), "foreign audience refused with grpc-status 16: R1 only, R6 passes: " + codes(grpc, refusedRun));
            check(codes(statusOnly, refusedRun).equals(List.of("constraint:R1", "constraint:R6")), "without deniedValues the HTTP status 200 of a refused call counts as served: " + codes(statusOnly, refusedRun));
            Event served3 = new Event();     // the same foreign presentation, answered with grpc-status 0
            served3.inResponseTo = r3.exchange; served3.src = "RS"; served3.dst = "User-Agent"; served3.status = "received";
            served3.httpSummary = "200"; served3.genericLabel = "Response"; served3.label = "Response";
            served3.metadata.put("grpc-status", new String[]{"0", "header"});
            check(codes(grpc, List.of(r3, served3)).equals(List.of("constraint:R1", "constraint:R6")), "foreign audience served with grpc-status 0: R1 and R6");
            Event noStatus = new Event();    // a stream that the server answered and that was cut before its trailer section
            noStatus.inResponseTo = r3.exchange; noStatus.src = "RS"; noStatus.dst = "User-Agent"; noStatus.status = "received";
            noStatus.httpSummary = "200"; noStatus.genericLabel = "Response"; noStatus.label = "Response";
            check(codes(grpc, List.of(r3, noStatus)).equals(List.of("constraint:R1", "constraint:R6")), "a 200 response without grpc-status is not a denial");
        }
        if (failures > 0) { System.out.println(failures + " FAILED"); System.exit(1); }
        System.out.println("ALL HTTP/2 TESTS PASSED");
        System.exit(0);
    }
}
