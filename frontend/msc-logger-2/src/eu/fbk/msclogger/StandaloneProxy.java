package eu.fbk.msclogger;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;

/**
 * Standalone capture back-end: a forward proxy listening on the ports configured in "listeners".
 * Each listener corresponds to one sending actor (e.g. 8081 for the browser, i.e. the User-Agent, and 8082 for
 * the Client's back-channel requests). Every exchange is passed to the pipeline.
 *
 * Plain HTTP is always supported. HTTPS (CONNECT) is supported when the configuration has a "tls" section: the proxy
 * terminates TLS towards the client with the certificate of a test keystore, which the clients must trust, and opens
 * a TLS connection to the server, trusting the configured CA certificate. Without the "tls" section, CONNECT is
 * refused and the Burp extension can be used for TLS traffic.
 *
 * Usage: java -cp msc-logger-2.jar eu.fbk.msclogger.StandaloneProxy config.json
 */
public final class StandaloneProxy {

    private static SSLContext serverTls;   // presented to the clients after CONNECT
    private static SSLSocketFactory upstreamTls;
    private static Config config;

    public static void main(String[] args) throws Exception {
        Config cfg = Config.load(Paths.get(args[0]));
        config = cfg;
        if (!cfg.tlsKeystore.isEmpty()) initTls(cfg);
        Pipeline p = new Pipeline(cfg).addSink(Sinks.webApp(cfg, System.err)).addSink(Sinks.eventLog(cfg, System.err));
        for (String listener : cfg.listeners.keySet()) {
            int port = Integer.parseInt(listener);
            ServerSocket ss = new ServerSocket(port, 50, InetAddress.getLoopbackAddress());
            System.out.println("MSC Logger proxy: listener " + port + " -> source actor " + cfg.listeners.get(listener)
                    + (serverTls != null ? " (HTTP and HTTPS)" : " (HTTP)"));
            Thread t = new Thread(() -> {
                while (true) {
                    try {
                        Socket s = ss.accept();
                        new Thread(() -> handle(s, listener, p)).start();
                    } catch (IOException e) {
                        System.err.println(e.getMessage());
                    }
                }
            });
            t.start();
        }
    }

    private static void initTls(Config cfg) throws Exception {
        char[] pw = System.getenv().getOrDefault("MSC_LOGGER_TLS_PASSWORD", "").toCharArray();
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (FileInputStream in = new FileInputStream(cfg.tlsKeystore)) {
            ks.load(in, pw);
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, pw);
        serverTls = SSLContext.getInstance("TLS");
        serverTls.init(kmf.getKeyManagers(), null, null);
        KeyStore ts = KeyStore.getInstance(KeyStore.getDefaultType());
        ts.load(null, null);
        try (FileInputStream in = new FileInputStream(cfg.tlsTrust)) {
            ts.setCertificateEntry("ca", (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        SSLContext up = SSLContext.getInstance("TLS");
        up.init(null, tmf.getTrustManagers(), null);
        upstreamTls = up.getSocketFactory();
    }

    private static void handle(Socket client, String listener, Pipeline p) {
        try (Socket c = client) {
            c.setSoTimeout(30000);
            InputStream in = c.getInputStream();
            byte[] head = readHead(in);
            if (head.length == 0) return;
            if (config != null && config.http2 && Http2.isPrefaceHead(head)) {
                // HTTP/2 in cleartext with prior knowledge, sent directly to the listener (RFC 9113, Section 3.3)
                String upstream = config.upstreams.get(listener);
                if (upstream == null || !readPrefaceRest(in)) return;
                c.setSoTimeout(0);
                http2(in, c.getOutputStream(), listener, p, upstream, false, false);
                return;
            }
            String[] reqLine = new String(head, StandardCharsets.ISO_8859_1).split("\r\n")[0].split(" ");
            if (reqLine.length >= 3 && reqLine[0].equals("CONNECT")) {
                boolean h2 = config != null && config.http2;
                if (serverTls == null && !h2) {
                    c.getOutputStream().write("HTTP/1.1 501 Not Implemented\r\nConnection: close\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                    return;
                }
                String authority = reqLine[1];
                c.getOutputStream().write("HTTP/1.1 200 Connection Established\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1));
                c.getOutputStream().flush();
                String h = authority.substring(0, authority.lastIndexOf(':'));
                if (h2) {
                    // the tunnel carries TLS (first octet 0x16, a handshake record) or a cleartext connection
                    int first = in.read();
                    if (first < 0) return;
                    if (first != 0x16) {
                        java.io.PushbackInputStream pin = new java.io.PushbackInputStream(in, 1);
                        pin.unread(first);
                        byte[] innerHead = readHead(pin);
                        if (Http2.isPrefaceHead(innerHead)) {
                            if (readPrefaceRest(pin)) { c.setSoTimeout(0); http2(pin, c.getOutputStream(), listener, p, authority, false, true); }
                        } else if (innerHead.length > 0) exchange(innerHead, pin, c.getOutputStream(), listener, p, authority, false);
                        return;
                    }
                    if (serverTls == null) return;
                    SSLSocket tls = (SSLSocket) serverTls.getSocketFactory().createSocket(c,
                            new java.io.ByteArrayInputStream(new byte[]{(byte) first}), false);
                    javax.net.ssl.SSLParameters sp = tls.getSSLParameters();
                    sp.setApplicationProtocols(new String[]{"h2", "http/1.1"});     // ALPN (RFC 9113, Section 3.2)
                    tls.setSSLParameters(sp);
                    tls.startHandshake();
                    try (SSLSocket t = tls) {
                        if ("h2".equals(t.getApplicationProtocol())) {
                            byte[] innerHead = readHead(t.getInputStream());
                            if (Http2.isPrefaceHead(innerHead) && readPrefaceRest(t.getInputStream())) {
                                c.setSoTimeout(0);
                                http2(t.getInputStream(), t.getOutputStream(), listener, p, authority, true, true);
                            }
                        } else {
                            byte[] innerHead = readHead(t.getInputStream());
                            if (innerHead.length > 0) exchange(innerHead, t.getInputStream(), t.getOutputStream(), listener, p, authority, true);
                        }
                    }
                    return;
                }
                SSLSocket tls = (SSLSocket) serverTls.getSocketFactory().createSocket(c, h, c.getPort(), false);
                tls.setUseClientMode(false);
                tls.startHandshake();
                try (SSLSocket t = tls) {
                    byte[] innerHead = readHead(t.getInputStream());
                    if (innerHead.length > 0) exchange(innerHead, t.getInputStream(), t.getOutputStream(), listener, p, authority, true);
                }
                return;
            }
            if (reqLine.length < 3) return;
            exchange(head, in, c.getOutputStream(), listener, p, null, false);
        } catch (Exception e) {
            System.err.println("MSC Logger proxy: " + e);
        }
    }

    /** Reads the last 6 octets of the HTTP/2 client connection preface ("SM" and an empty line). */
    private static boolean readPrefaceRest(InputStream in) throws IOException {
        byte[] rest = in.readNBytes(6);
        return rest.length == 6 && new String(rest, StandardCharsets.ISO_8859_1).equals("SM\r\n\r\n");
    }

    /**
     * Relays an HTTP/2 connection, whose preface has been read, to its server (over TLS with ALPN h2 if tls is true)
     * and feeds the pipeline with its exchanges (see {@link Http2}).
     */
    private static void http2(InputStream in, OutputStream out, String listener, Pipeline p, String host, boolean tls,
                              boolean hostFromAuthority) throws Exception {
        String h = host.contains(":") ? host.substring(0, host.lastIndexOf(':')) : host;
        int port = host.contains(":") ? Integer.parseInt(host.substring(host.lastIndexOf(':') + 1)) : (tls ? 443 : 80);
        try (Socket up = tls ? upstreamTls.createSocket(h, port) : new Socket(h, port)) {
            if (up instanceof SSLSocket) {
                javax.net.ssl.SSLParameters sp = ((SSLSocket) up).getSSLParameters();
                sp.setEndpointIdentificationAlgorithm("HTTPS");
                sp.setApplicationProtocols(new String[]{"h2"});
                ((SSLSocket) up).setSSLParameters(sp);
                ((SSLSocket) up).startHandshake();
                if (!"h2".equals(((SSLSocket) up).getApplicationProtocol())) throw new IOException("the server did not select h2: " + host);
            }
            Http2.relay(in, out, up.getInputStream(), up.getOutputStream(), new Http2.Session(listener, host, hostFromAuthority, p));
        }
    }

    /** Forwards one request to its server (over TLS if tls is true), returns the response, and feeds the pipeline. */
    private static void exchange(byte[] head, InputStream in, OutputStream out, String listener, Pipeline p,
                                 String authority, boolean tls) throws Exception {
        String[] lines = new String(head, StandardCharsets.ISO_8859_1).split("\r\n");
        String[] reqLine = lines[0].split(" ");
        int len = 0;
        StringBuilder fwdHeaders = new StringBuilder();
        String hostHeader = null;
        for (int i = 1; i < lines.length; i++) {
            String l = lines[i];
            String name = l.contains(":") ? l.substring(0, l.indexOf(':')).trim().toLowerCase() : "";
            if (name.equals("content-length")) len = Integer.parseInt(l.substring(l.indexOf(':') + 1).trim());
            if (name.equals("host")) hostHeader = l.substring(l.indexOf(':') + 1).trim();
            if (name.equals("proxy-connection") || name.equals("connection") || name.equals("accept-encoding") || name.equals("keep-alive")) continue;
            fwdHeaders.append(l).append("\r\n");
        }
        byte[] body = in.readNBytes(len);
        String target = reqLine[1];
        String host = authority != null ? authority : hostHeader;
        String originForm = target;
        if (target.startsWith("http://") || target.startsWith("https://")) {
            String rest = target.substring(target.indexOf("//") + 2);
            int slash = rest.indexOf('/');
            if (host == null) host = slash < 0 ? rest : rest.substring(0, slash);
            originForm = slash < 0 ? "/" : rest.substring(slash);
        }
        if (host == null) return;
        String h = host.contains(":") ? host.substring(0, host.lastIndexOf(':')) : host;
        int port = host.contains(":") ? Integer.parseInt(host.substring(host.lastIndexOf(':') + 1)) : (tls ? 443 : 80);
        String fwd = reqLine[0] + " " + originForm + " " + reqLine[2] + "\r\n" + fwdHeaders + "Connection: close\r\n\r\n";
        ByteArrayOutputStream request = new ByteArrayOutputStream();
        request.write(fwd.getBytes(StandardCharsets.ISO_8859_1));
        request.write(body);
        HttpExchange seen = new HttpExchange(listener, System.currentTimeMillis(), request.toByteArray(), null, host);
        p.process(seen, Pipeline.Emit.REQUEST);
        byte[] response;
        try (Socket up = tls ? upstreamTls.createSocket(h, port) : new Socket(h, port)) {
            if (up instanceof SSLSocket) {   // verify that the server certificate matches the host
                javax.net.ssl.SSLParameters sp = ((SSLSocket) up).getSSLParameters();
                sp.setEndpointIdentificationAlgorithm("HTTPS");
                ((SSLSocket) up).setSSLParameters(sp);
            }
            up.setSoTimeout(30000);
            OutputStream uo = up.getOutputStream();
            uo.write(request.toByteArray());
            uo.flush();
            response = up.getInputStream().readAllBytes();
        }
        // Each event is logged before its message is forwarded (the request above, the response here), so a message
        // that a party sends after receiving another one through the proxy is always logged after it.
        HttpExchange done = new HttpExchange(listener, System.currentTimeMillis(), request.toByteArray(), response, host);
        done.exchangeId = seen.exchangeId;
        p.process(done, Pipeline.Emit.RESPONSE);
        out.write(response);
        out.flush();
    }

    private static byte[] readHead(InputStream in) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        int state = 0, ch;
        while ((ch = in.read()) != -1) {
            b.write(ch);
            if ((state == 0 || state == 2) && ch == '\r') state++;
            else if ((state == 1 || state == 3) && ch == '\n') state++;
            else state = ch == '\r' ? 1 : 0;
            if (state == 4) break;
        }
        return b.toByteArray();
    }
}
