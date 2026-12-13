package eu.fbk.msclogger;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Capture of HTTP/2 connections (RFC 9113), in cleartext with prior knowledge ("h2c", Section 3.3) and over TLS with
 * the ALPN identifier "h2" (Section 3.2). gRPC uses HTTP/2 only: the method is the ":path" of a POST request, the
 * call credentials are request header fields (the bearer token is "authorization: Bearer ...") and the outcome is in
 * the "grpc-status" field of the trailer section.
 *
 * The Logger does not terminate HTTP/2: it relays every frame unchanged between the two parties and decodes a copy
 * (frames of Section 6, field blocks with HPACK, RFC 7541), so that flow control, settings and stream states stay
 * those of the two endpoints. Each stream is one exchange. It is handed to the {@link Pipeline} as the equivalent
 * HTTP/1.1 messages (RFC 9113, Section 8.3.1: ":method", ":path" and ":authority" are the request line and the Host
 * field; ":status" is the status line; the trailer fields follow the header fields), so that a request and its
 * response are recorded exactly as on the HTTP/1.1 path. As there, an event is logged before its last frame is
 * forwarded: the request when the client ends it or the server starts to answer, the response when the server ends
 * the stream or one side resets it.
 */
public final class Http2 {
    private Http2() { }

    /** The client connection preface (RFC 9113, Section 3.4). */
    public static final byte[] PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1);
    private static final int MAX_BODY = 1 << 20;   // bytes of a message body kept for the event

    /** True if the bytes read up to the first empty line are the first 18 octets of the connection preface. */
    public static boolean isPrefaceHead(byte[] head) {
        if (head.length != 18) return false;
        for (int i = 0; i < 18; i++) if (head[i] != PREFACE[i]) return false;
        return true;
    }

    /** One HTTP/2 stream: the request and the response of an exchange, as they are decoded. */
    private static final class Stream {
        List<String[]> reqHeaders, resHeaders;
        final ByteArrayOutputStream reqBody = new ByteArrayOutputStream(), resBody = new ByteArrayOutputStream();
        boolean reqEmitted;
        byte[] rawRequest;
        String exchangeId;
    }

    /** The field block being received in one direction (HEADERS or PUSH_PROMISE, then CONTINUATION frames). */
    private static final class Block {
        int stream = -1;                 // -1: none in progress
        boolean endStream, discard;
        ByteArrayOutputStream fragment = new ByteArrayOutputStream();
    }

    /** The decoder of one connection: fed with every frame of both directions, in the order in which they are relayed. */
    public static final class Session {
        private final String listener, host;
        private final boolean hostFromAuthority;
        private final Pipeline pipeline;
        private final Hpack fromClient = new Hpack(), fromServer = new Hpack();
        private final Block clientBlock = new Block(), serverBlock = new Block();
        private final Map<Integer, Stream> streams = new LinkedHashMap<>();

        /**
         * @param host               host[:port] of the server of this connection
         * @param hostFromAuthority  true: the Host of a request is its ":authority" (a tunnel opened with CONNECT, as
         *                           the Host header on the HTTP/1.1 path); false: it is always {@code host} (a
         *                           listener with a configured upstream, where ":authority" names the Logger)
         */
        public Session(String listener, String host, boolean hostFromAuthority, Pipeline pipeline) {
            this.listener = listener;
            this.host = host;
            this.hostFromAuthority = hostFromAuthority;
            this.pipeline = pipeline;
        }

        /** Decodes one frame (type, flags, stream identifier and payload, RFC 9113, Section 4.1) before it is forwarded. */
        public synchronized void frame(boolean client, int type, int flags, int streamId, byte[] payload) {
            try {
                Block blk = client ? clientBlock : serverBlock;
                switch (type) {
                    case 0x0: {                                   // DATA (Section 6.1)
                        byte[] d = unpad(payload, flags, 0);
                        Stream s = streams.get(streamId);
                        if (s != null) {
                            ByteArrayOutputStream b = client ? s.reqBody : s.resBody;
                            if (b.size() + d.length <= MAX_BODY) b.write(d, 0, d.length);
                            if ((flags & 0x1) != 0) end(client, streamId, s);
                        }
                        break;
                    }
                    case 0x1: {                                   // HEADERS (Section 6.2); PRIORITY flag: 5 octets
                        byte[] d = unpad(payload, flags, (flags & 0x20) != 0 ? 5 : 0);
                        blk.stream = streamId; blk.endStream = (flags & 0x1) != 0; blk.discard = false;
                        blk.fragment = new ByteArrayOutputStream();
                        blk.fragment.write(d, 0, d.length);
                        if ((flags & 0x4) != 0) fields(client, blk);
                        break;
                    }
                    case 0x5: {                                   // PUSH_PROMISE (Section 6.6): decoded for the HPACK state only
                        byte[] d = unpad(payload, flags, 4);
                        blk.stream = streamId; blk.endStream = false; blk.discard = true;
                        blk.fragment = new ByteArrayOutputStream();
                        blk.fragment.write(d, 0, d.length);
                        if ((flags & 0x4) != 0) fields(client, blk);
                        break;
                    }
                    case 0x9:                                     // CONTINUATION (Section 6.10)
                        if (blk.stream < 0) break;
                        blk.fragment.write(payload, 0, payload.length);
                        if ((flags & 0x4) != 0) fields(client, blk);
                        break;
                    case 0x3: {                                   // RST_STREAM (Section 6.4): the exchange ends here
                        Stream s = streams.remove(streamId);
                        if (s != null) finish(s);
                        break;
                    }
                    default:                                      // SETTINGS, PING, GOAWAY, WINDOW_UPDATE, PRIORITY: relayed only
                }
            } catch (RuntimeException | IOException e) {
                System.err.println("MSC Logger proxy: HTTP/2 frame not decoded: " + e);
            }
        }

        /** The connection is closed: the exchanges still open are recorded with what was received. */
        public synchronized void close() {
            for (Stream s : new ArrayList<>(streams.values())) finish(s);
            streams.clear();
        }

        private void fields(boolean client, Block blk) throws IOException {
            List<String[]> fs = (client ? fromClient : fromServer).decode(blk.fragment.toByteArray());
            int id = blk.stream;
            blk.stream = -1;
            if (blk.discard) return;
            Stream s = streams.get(id);
            if (client) {
                if (s == null) { s = new Stream(); s.reqHeaders = fs; streams.put(id, s); }
                else if (!s.reqEmitted) s.reqHeaders.addAll(fs);          // trailer section of the request
            } else {
                if (s == null) return;
                String status = HttpExchange.header(fs, ":status");
                if (status != null && status.startsWith("1")) return;     // interim response (RFC 9110, Section 15.2)
                if (!s.reqEmitted) request(s);                            // the server answers: the request is logged first
                if (s.resHeaders == null) s.resHeaders = fs; else s.resHeaders.addAll(fs);   // header, then trailer section
            }
            if (blk.endStream) end(client, id, s);
        }

        private void end(boolean client, int id, Stream s) {
            if (client) { if (!s.reqEmitted) request(s); }
            else { streams.remove(id); finish(s); }
        }

        private void finish(Stream s) {
            if (!s.reqEmitted) request(s);
            if (s.resHeaders == null || HttpExchange.header(s.resHeaders, ":status") == null) return;
            ByteArrayOutputStream raw = new ByteArrayOutputStream();
            StringBuilder h = new StringBuilder("HTTP/2 ").append(clean(HttpExchange.header(s.resHeaders, ":status"))).append("\r\n");
            for (String[] f : s.resHeaders) if (!f[0].startsWith(":")) h.append(clean(f[0])).append(": ").append(clean(f[1])).append("\r\n");
            h.append("\r\n");
            byte[] hb = h.toString().getBytes(StandardCharsets.ISO_8859_1);
            raw.write(hb, 0, hb.length);
            raw.write(s.resBody.toByteArray(), 0, s.resBody.size());
            HttpExchange done = new HttpExchange(listener, System.currentTimeMillis(), s.rawRequest, raw.toByteArray(), host);
            done.exchangeId = s.exchangeId;
            pipeline.process(done, Pipeline.Emit.RESPONSE);
        }

        private void request(Stream s) {
            s.reqEmitted = true;
            String method = HttpExchange.header(s.reqHeaders, ":method"), path = HttpExchange.header(s.reqHeaders, ":path");
            String authority = HttpExchange.header(s.reqHeaders, ":authority");
            if (authority == null) authority = HttpExchange.header(s.reqHeaders, "host");
            String target = hostFromAuthority && authority != null && !authority.isEmpty() ? authority : host;
            StringBuilder h = new StringBuilder(clean(method == null ? "" : method)).append(' ')
                    .append(clean(path == null || path.isEmpty() ? "/" : path)).append(" HTTP/2\r\n");
            h.append("Host: ").append(clean(target)).append("\r\n");
            StringBuilder cookie = new StringBuilder();   // RFC 9113, Section 8.2.3: cookie pairs may be sent as separate fields
            for (String[] f : s.reqHeaders) {
                if (f[0].startsWith(":") || f[0].equalsIgnoreCase("host")) continue;
                if (f[0].equalsIgnoreCase("cookie")) { cookie.append(cookie.length() == 0 ? "" : "; ").append(clean(f[1])); continue; }
                h.append(clean(f[0])).append(": ").append(clean(f[1])).append("\r\n");
            }
            if (cookie.length() > 0) h.append("cookie: ").append(cookie).append("\r\n");
            h.append("\r\n");
            ByteArrayOutputStream raw = new ByteArrayOutputStream();
            byte[] hb = h.toString().getBytes(StandardCharsets.ISO_8859_1);
            raw.write(hb, 0, hb.length);
            raw.write(s.reqBody.toByteArray(), 0, s.reqBody.size());
            s.rawRequest = raw.toByteArray();
            HttpExchange seen = new HttpExchange(listener, System.currentTimeMillis(), s.rawRequest, null, host);
            s.exchangeId = seen.exchangeId;
            pipeline.process(seen, Pipeline.Emit.REQUEST);
        }
    }

    /** A field name or value on one line (HTTP/2 forbids CR, LF and NUL in them: RFC 9113, Section 8.2.1). */
    private static String clean(String s) {
        return s.replace('\r', ' ').replace('\n', ' ').replace('\0', ' ');
    }

    /** Removes the padding (flag PADDED, 0x8) and the first {@code skip} octets after the pad length. */
    private static byte[] unpad(byte[] p, int flags, int skip) throws IOException {
        int start = 0, end = p.length;
        if ((flags & 0x8) != 0) {
            if (p.length < 1) throw new IOException("padded frame without pad length");
            end -= p[0] & 0xff;
            start = 1;
        }
        start += skip;
        if (start > end) throw new IOException("frame shorter than its fixed fields");
        byte[] d = new byte[end - start];
        System.arraycopy(p, start, d, 0, d.length);
        return d;
    }

    /**
     * Relays an HTTP/2 connection between a client and a server until one side closes it. The client connection
     * preface must already have been read from {@code cin}; it is sent to the server here.
     */
    public static void relay(InputStream cin, OutputStream cout, InputStream sin, OutputStream sout, Session session) {
        Thread back = new Thread(() -> {
            pump(sin, cout, session, false);
            try { cout.close(); } catch (IOException ignored) { }
        });
        try {
            sout.write(PREFACE);
            sout.flush();
            back.start();
            pump(cin, sout, session, true);
        } catch (IOException ignored) {
            // the server is gone: the exchanges seen so far are recorded below
        } finally {
            try { sout.close(); } catch (IOException ignored) { }
            try { sin.close(); } catch (IOException ignored) { }
            try { back.join(2000); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
            session.close();
        }
    }

    private static void pump(InputStream in, OutputStream out, Session session, boolean client) {
        try {
            byte[] head = new byte[9];
            while (true) {
                if (in.readNBytes(head, 0, 9) < 9) return;
                int len = ((head[0] & 0xff) << 16) | ((head[1] & 0xff) << 8) | (head[2] & 0xff);
                int id = ((head[5] & 0x7f) << 24) | ((head[6] & 0xff) << 16) | ((head[7] & 0xff) << 8) | (head[8] & 0xff);
                byte[] payload = in.readNBytes(len);
                if (payload.length < len) return;
                session.frame(client, head[3] & 0xff, head[4] & 0xff, id, payload);
                synchronized (out) {
                    out.write(head);
                    out.write(payload);
                    out.flush();
                }
            }
        } catch (IOException ignored) {
            // a side closed the connection
        }
    }

    // ---- HPACK (RFC 7541) ------------------------------------------------------------------------------------

    /** Decoder of the field blocks of one direction of a connection, with its dynamic table. */
    public static final class Hpack {
        private final List<String[]> dynamic = new ArrayList<>();   // newest first (RFC 7541, Section 2.3.2)
        private int size, max = 4096;                                // SETTINGS_HEADER_TABLE_SIZE, initial value

        private byte[] b;
        private int pos;

        /** Decodes one complete field block into its field lines {name, value}, in order. */
        public List<String[]> decode(byte[] block) throws IOException {
            b = block;
            pos = 0;
            List<String[]> out = new ArrayList<>();
            try {
                while (pos < b.length) {
                    int c = b[pos] & 0xff;
                    if ((c & 0x80) != 0) {                         // indexed field (Section 6.1)
                        String[] e = entry(integer(7));
                        out.add(new String[]{e[0], e[1]});
                    } else if ((c & 0x40) != 0) {                  // literal with incremental indexing (Section 6.2.1)
                        int i = integer(6);
                        String name = i == 0 ? string() : entry(i)[0];
                        String value = string();
                        add(name, value);
                        out.add(new String[]{name, value});
                    } else if ((c & 0x20) != 0) {                  // dynamic table size update (Section 6.3)
                        max = integer(5);
                        evict(0);
                    } else {                                       // literal without indexing or never indexed (6.2.2, 6.2.3)
                        int i = integer(4);
                        String name = i == 0 ? string() : entry(i)[0];
                        out.add(new String[]{name, string()});
                    }
                }
            } catch (ArrayIndexOutOfBoundsException e) {
                throw new IOException("truncated field block");
            }
            return out;
        }

        private String[] entry(int i) throws IOException {
            if (i >= 1 && i <= STATIC.length) return STATIC[i - 1];
            int d = i - STATIC.length - 1;
            if (d < 0 || d >= dynamic.size()) throw new IOException("HPACK index " + i + " out of the tables");
            return dynamic.get(d);
        }

        private void add(String name, String value) {
            int s = name.length() + value.length() + 32;            // entry size (Section 4.1)
            evict(s);
            if (s > max) return;                                    // larger than the table: the table is emptied (Section 4.4)
            dynamic.add(0, new String[]{name, value});
            size += s;
        }

        private void evict(int room) {
            while (!dynamic.isEmpty() && size + room > max) {
                String[] e = dynamic.remove(dynamic.size() - 1);
                size -= e[0].length() + e[1].length() + 32;
            }
        }

        private int integer(int prefix) throws IOException {       // Section 5.1
            int mask = (1 << prefix) - 1, v = b[pos++] & mask;
            if (v < mask) return v;
            int m = 0, c;
            do {
                c = b[pos++] & 0xff;
                if (m > 28) throw new IOException("HPACK integer too large");
                v += (c & 0x7f) << m;
                m += 7;
            } while ((c & 0x80) != 0);
            return v;
        }

        private String string() throws IOException {               // Section 5.2; octets kept as ISO-8859-1 characters
            boolean huffman = (b[pos] & 0x80) != 0;
            int len = integer(7);
            if (len < 0 || pos + len > b.length) throw new IOException("truncated string literal");
            String s = huffman ? huffman(b, pos, len) : new String(b, pos, len, StandardCharsets.ISO_8859_1);
            pos += len;
            return s;
        }
    }

    private static String huffman(byte[] b, int off, int len) throws IOException {
        StringBuilder out = new StringBuilder();
        int node = 0;
        for (int i = off; i < off + len; i++)
            for (int bit = 7; bit >= 0; bit--) {
                node = TREE[node][(b[i] >> bit) & 1];
                if (node == 0) throw new IOException("invalid Huffman code");
                if (LEAF[node] >= 0) {
                    if (LEAF[node] == 256) throw new IOException("EOS in a Huffman string");
                    out.append((char) LEAF[node]);
                    node = 0;
                }
            }
        return out.toString();   // the bits left are the padding (Section 5.2)
    }

    /** The static table (RFC 7541, Appendix A). */
    private static final String[][] STATIC = {
        {":authority", ""}, {":method", "GET"}, {":method", "POST"}, {":path", "/"}, {":path", "/index.html"},
        {":scheme", "http"}, {":scheme", "https"}, {":status", "200"}, {":status", "204"}, {":status", "206"},
        {":status", "304"}, {":status", "400"}, {":status", "404"}, {":status", "500"}, {"accept-charset", ""},
        {"accept-encoding", "gzip, deflate"}, {"accept-language", ""}, {"accept-ranges", ""}, {"accept", ""},
        {"access-control-allow-origin", ""}, {"age", ""}, {"allow", ""}, {"authorization", ""}, {"cache-control", ""},
        {"content-disposition", ""}, {"content-encoding", ""}, {"content-language", ""}, {"content-length", ""},
        {"content-location", ""}, {"content-range", ""}, {"content-type", ""}, {"cookie", ""}, {"date", ""}, {"etag", ""},
        {"expect", ""}, {"expires", ""}, {"from", ""}, {"host", ""}, {"if-match", ""}, {"if-modified-since", ""},
        {"if-none-match", ""}, {"if-range", ""}, {"if-unmodified-since", ""}, {"last-modified", ""}, {"link", ""},
        {"location", ""}, {"max-forwards", ""}, {"proxy-authenticate", ""}, {"proxy-authorization", ""}, {"range", ""},
        {"referer", ""}, {"refresh", ""}, {"retry-after", ""}, {"server", ""}, {"set-cookie", ""},
        {"strict-transport-security", ""}, {"transfer-encoding", ""}, {"user-agent", ""}, {"vary", ""}, {"via", ""},
        {"www-authenticate", ""}};

    /** The Huffman code (RFC 7541, Appendix B): code and length in bits of the symbols 0-255 and EOS (256). */
    private static final int[] CODES = {
        0x1ff8,0x7fffd8,0xfffffe2,0xfffffe3,0xfffffe4,0xfffffe5,0xfffffe6,0xfffffe7,0xfffffe8,0xffffea,0x3ffffffc,0xfffffe9,
        0xfffffea,0x3ffffffd,0xfffffeb,0xfffffec,0xfffffed,0xfffffee,0xfffffef,0xffffff0,0xffffff1,0xffffff2,0x3ffffffe,
        0xffffff3,0xffffff4,0xffffff5,0xffffff6,0xffffff7,0xffffff8,0xffffff9,0xffffffa,0xffffffb,0x14,0x3f8,0x3f9,0xffa,
        0x1ff9,0x15,0xf8,0x7fa,0x3fa,0x3fb,0xf9,0x7fb,0xfa,0x16,0x17,0x18,0x0,0x1,0x2,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x5c,
        0xfb,0x7ffc,0x20,0xffb,0x3fc,0x1ffa,0x21,0x5d,0x5e,0x5f,0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x6b,
        0x6c,0x6d,0x6e,0x6f,0x70,0x71,0x72,0xfc,0x73,0xfd,0x1ffb,0x7fff0,0x1ffc,0x3ffc,0x22,0x7ffd,0x3,0x23,0x4,0x24,0x5,0x25,
        0x26,0x27,0x6,0x74,0x75,0x28,0x29,0x2a,0x7,0x2b,0x76,0x2c,0x8,0x9,0x2d,0x77,0x78,0x79,0x7a,0x7b,0x7ffe,0x7fc,0x3ffd,
        0x1ffd,0xffffffc,0xfffe6,0x3fffd2,0xfffe7,0xfffe8,0x3fffd3,0x3fffd4,0x3fffd5,0x7fffd9,0x3fffd6,0x7fffda,0x7fffdb,
        0x7fffdc,0x7fffdd,0x7fffde,0xffffeb,0x7fffdf,0xffffec,0xffffed,0x3fffd7,0x7fffe0,0xffffee,0x7fffe1,0x7fffe2,0x7fffe3,
        0x7fffe4,0x1fffdc,0x3fffd8,0x7fffe5,0x3fffd9,0x7fffe6,0x7fffe7,0xffffef,0x3fffda,0x1fffdd,0xfffe9,0x3fffdb,0x3fffdc,
        0x7fffe8,0x7fffe9,0x1fffde,0x7fffea,0x3fffdd,0x3fffde,0xfffff0,0x1fffdf,0x3fffdf,0x7fffeb,0x7fffec,0x1fffe0,0x1fffe1,
        0x3fffe0,0x1fffe2,0x7fffed,0x3fffe1,0x7fffee,0x7fffef,0xfffea,0x3fffe2,0x3fffe3,0x3fffe4,0x7ffff0,0x3fffe5,0x3fffe6,
        0x7ffff1,0x3ffffe0,0x3ffffe1,0xfffeb,0x7fff1,0x3fffe7,0x7ffff2,0x3fffe8,0x1ffffec,0x3ffffe2,0x3ffffe3,0x3ffffe4,
        0x7ffffde,0x7ffffdf,0x3ffffe5,0xfffff1,0x1ffffed,0x7fff2,0x1fffe3,0x3ffffe6,0x7ffffe0,0x7ffffe1,0x3ffffe7,0x7ffffe2,
        0xfffff2,0x1fffe4,0x1fffe5,0x3ffffe8,0x3ffffe9,0xffffffd,0x7ffffe3,0x7ffffe4,0x7ffffe5,0xfffec,0xfffff3,0xfffed,
        0x1fffe6,0x3fffe9,0x1fffe7,0x1fffe8,0x7ffff3,0x3fffea,0x3fffeb,0x1ffffee,0x1ffffef,0xfffff4,0xfffff5,0x3ffffea,
        0x7ffff4,0x3ffffeb,0x7ffffe6,0x3ffffec,0x3ffffed,0x7ffffe7,0x7ffffe8,0x7ffffe9,0x7ffffea,0x7ffffeb,0xffffffe,
        0x7ffffec,0x7ffffed,0x7ffffee,0x7ffffef,0x7fffff0,0x3ffffee,0x3fffffff};
    private static final int[] LENGTHS = {
        13,23,28,28,28,28,28,28,28,24,30,28,28,30,28,28,28,28,28,28,28,28,30,28,28,28,28,28,28,28,28,28,6,10,10,12,13,6,8,11,
        10,10,8,11,8,6,6,6,5,5,5,6,6,6,6,6,6,6,7,8,15,6,12,10,13,6,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,7,8,7,8,13,19,13,14,
        6,15,5,6,5,6,5,6,6,6,5,7,7,6,6,6,5,6,7,6,5,5,6,7,7,7,7,7,15,11,14,13,28,20,22,20,20,22,22,22,23,22,23,23,23,23,23,24,23,
        24,24,22,23,24,23,23,23,23,21,22,23,22,23,23,24,22,21,20,22,22,23,23,21,23,22,22,24,21,22,23,23,21,21,22,21,23,22,23,
        23,20,22,22,22,23,22,22,23,26,26,20,19,22,23,22,25,26,26,26,27,27,26,24,25,19,21,26,27,27,26,27,24,21,21,26,26,28,27,
        27,27,20,24,20,21,22,21,21,23,22,22,25,25,24,24,26,23,26,27,26,26,27,27,27,27,27,28,27,27,27,27,27,26,30};

    private static final int[][] TREE;   // node -> child for bit 0 and 1 (0 = none); node 0 is the root
    private static final int[] LEAF;     // node -> symbol, or -1
    static {
        int[][] tree = new int[600][2];
        int[] leaf = new int[600];
        java.util.Arrays.fill(leaf, -1);
        int next = 1;
        for (int sym = 0; sym < CODES.length; sym++) {
            int node = 0;
            for (int bit = LENGTHS[sym] - 1; bit >= 0; bit--) {
                int v = (CODES[sym] >>> bit) & 1;
                if (tree[node][v] == 0) tree[node][v] = next++;
                node = tree[node][v];
            }
            leaf[node] = sym;
        }
        TREE = tree;
        LEAF = leaf;
    }
}
