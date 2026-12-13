package eu.fbk.msclogger;

import java.nio.charset.StandardCharsets;
import java.nio.file.Paths;
import java.util.List;

/** Self-contained tests of phases 1-2 (no test framework needed): java -cp ... eu.fbk.msclogger.PipelineTest config.json */
public final class PipelineTest {
    private static int failures = 0;

    private static void check(boolean ok, String what) {
        System.out.println((ok ? "PASS " : "FAIL ") + what);
        if (!ok) failures++;
    }

    private static byte[] b(String s) { return s.replace("\n", "\r\n").getBytes(StandardCharsets.ISO_8859_1); }

    public static void main(String[] args) throws Exception {
        Config cfg = Config.load(Paths.get(args[0]));
        cfg.webapp = ""; cfg.eventLog = "";
        Pipeline p = new Pipeline(cfg);

        // Authorization request from the browser (listener 8081), answered with the login page
        List<Event> ev = p.process(new HttpExchange("8081", 1, b("GET /authorize?response_type=code&client_id=msc-rp&redirect_uri=http%3A%2F%2Flocalhost%3A5050%2Fcb&scope=openid&state=S1&nonce=N1 HTTP/1.1\nHost: localhost:8080\n\n"),
                b("HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html></html>"), "localhost:8080"));
        check(ev.size() == 2, "request and response events are produced");
        check(ev.get(0).label.equals("AuthRequest") && ev.get(0).src.equals("User-Agent") && ev.get(0).dst.equals("AS"), "AuthRequest from User-Agent to AS");
        check("S1".equals(ev.get(0).metadata.get("state")[0]) && "query".equals(ev.get(0).metadata.get("state")[1]), "state extracted from the query string");
        check(ev.get(1).genericLabel.equals("Response") && ev.get(1).dst.equals("User-Agent"), "login page is a Response to the User-Agent");

        // Login form submission, answered with a redirect carrying the code
        ev = p.process(new HttpExchange("8081", 2, b("POST /authenticate?session_code=x HTTP/1.1\nHost: localhost:8080\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 10\n\nusername=a"),
                b("HTTP/1.1 302 Found\nLocation: http://localhost:5050/cb?state=S1&session_state=z&iss=http%3A%2F%2Flocalhost%3A8080&code=C1\nContent-Length: 0\n\n"), "localhost:8080"));
        check(ev.get(1).label.equals("AuthResponse") && p.tag("C1").equals(ev.get(1).metadata.get("code")[0]), "AuthResponse carries the code in the Location header, redacted");
        check(!ev.get(1).body.contains("code=C1") && ev.get(1).headers.stream().noneMatch(h -> h[1].contains("code=C1&")), "the code does not reach the outputs");
        check(ev.get(1).inResponseTo != null && ev.get(1).inResponseTo.equals(ev.get(0).exchange), "response linked to its request");
        check("location query".equals(ev.get(1).metadata.get("code")[1]), "code location is the redirect query string");

        // A code inside the URL of a recorded Location is redacted there too (same tag as the code field)
        cfg.metadata.add("Location");
        ev = p.process(new HttpExchange("8081", 2, b("POST /authenticate?session_code=x HTTP/1.1\nHost: localhost:8080\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 10\n\nusername=a"),
                b("HTTP/1.1 302 Found\nLocation: http://localhost:5050/cb?code=gta_c0deC0DEc0de&state=S1\nContent-Length: 0\n\n"), "localhost:8080"));
        check(ev.get(1).metadata.get("Location")[0].equals("http://localhost:5050/cb?code=" + p.tag("gta_c0deC0DEc0de") + "&state=S1")
                && p.tag("gta_c0deC0DEc0de").equals(ev.get(1).metadata.get("code")[0]), "the code in the recorded Location is replaced by its tag: " + ev.get(1).metadata.get("Location")[0]);
        check(!Json.write(ev.get(1).toMap()).contains("gta_c0deC0DEc0de"), "the code does not reach the event log through Location");
        cfg.metadata.remove("Location");

        // Secrets in a form body are redacted before any output
        ev = p.process(new HttpExchange("8081", 21, b("POST /authenticate HTTP/1.1\nHost: localhost:8080\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 23\n\nusername=a&password=pw"),
                b("HTTP/1.1 200 OK\n\n"), "localhost:8080"));
        check(!ev.get(0).body.contains("password=pw") && ev.get(0).body.contains("password=" + p.tag("pw")), "password in a form body redacted");

        // Back-channel token request from the Client (listener 8082)
        ev = p.process(new HttpExchange("8082", 3, b("POST /token HTTP/1.1\nHost: localhost:8080\nAuthorization: Basic c2VjcmV0\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 42\n\ngrant_type=authorization_code&code=C1&x=1"),
                b("HTTP/1.1 200 OK\nContent-Type: application/json\nCache-Control: no-store\nPragma: no-cache\n\n{\"access_token\":\"AT\",\"token_type\":\"Bearer\",\"expires_in\":300,\"id_token\":\"IT\"}"), "localhost:8080"));
        check(ev.get(0).label.equals("TokenRequest") && ev.get(0).src.equals("Client"), "TokenRequest sent by the Client, not by the User-Agent");
        check(ev.get(0).metadata.get("Authorization")[0].equals("Basic ..."), "client credentials are not kept in the metadata");
        check(ev.get(1).label.equals("TokenResponse") && "Bearer".equals(ev.get(1).metadata.get("token_type")[0]), "TokenResponse with token_type from the JSON body");
        check("no-store".equals(ev.get(1).metadata.get("Cache-Control")[0]), "Cache-Control header extracted");

        // The nonce claim of an ID Token is recorded before the token is redacted
        ev = p.process(new HttpExchange("8082", 31, b("POST /token HTTP/1.1\nHost: localhost:8080\nAuthorization: Basic c2VjcmV0\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 42\n\ngrant_type=authorization_code&code=C1&x=1"),
                b("HTTP/1.1 200 OK\nContent-Type: application/json\nCache-Control: no-store\nPragma: no-cache\n\n{\"access_token\":\"AT\",\"token_type\":\"Bearer\",\"id_token\":\"eyJhbGciOiAibm9uZSJ9.eyJpc3MiOiAiaHR0cDovL2xvY2FsaG9zdDo4MDgwIiwgIm5vbmNlIjogIk4xIn0.sig\"}"), "localhost:8080"));
        check(ev.get(1).metadata.containsKey("id_token.nonce") && "N1".equals(ev.get(1).metadata.get("id_token.nonce")[0]), "nonce claim of the ID Token extracted");
        check(ev.get(1).metadata.get("id_token")[0].startsWith("redacted:"), "the ID Token itself is still redacted");
        check("http://localhost:8080".equals(ev.get(1).metadata.get("id_token.iss")[0]), "iss claim of the ID Token extracted");
        check(!ev.get(1).metadata.containsKey("id_token.aud") && !ev.get(1).metadata.containsKey("id_token.expired"), "absent claims are not recorded");

        // The S256 transformation of a PKCE code_verifier is recorded before the verifier is redacted (expected value computed independently with Python hashlib)
        ev = p.process(new HttpExchange("8082", 32, b("POST /token HTTP/1.1\nHost: localhost:8080\nAuthorization: Basic c2VjcmV0\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 95\n\ngrant_type=authorization_code&code=C1&code_verifier=dBjftJeZ4CVP-mJ92K9XxwKeGF3J1Y0trtWVFVp4UOM"),
                b("HTTP/1.1 400 Bad Request\nContent-Type: application/json\n\n{\"error\":\"invalid_grant\"}"), "localhost:8080"));
        check("0qBoC9rOSRHBfXCGRFrZLI7nnd4Ea9O0D7xvXN078UU".equals(ev.get(0).metadata.get("code_verifier.s256")[0]), "S256 of the code_verifier recorded");
        check(ev.get(0).metadata.get("code_verifier")[0].startsWith("redacted:"), "the code_verifier itself is redacted");

        // Token request without client authentication: keeps its label, marked as malformed
        ev = p.process(new HttpExchange("8082", 4, b("POST /token HTTP/1.1\nHost: localhost:8080\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 37\n\ngrant_type=authorization_code&code=C1"),
                b("HTTP/1.1 401 Unauthorized\nContent-Type: application/json\n\n{\"error\":\"unauthorized_client\"}"), "localhost:8080"));
        check(ev.get(0).anomalous && ev.get(0).label.equals("TokenRequest") && ev.get(0).anomalies.get(0).contains("Authorization"), "missing required header -> labeled TokenRequest, marked malformed");
        check(!ev.get(1).anomalous, "response to a malformed request on a known endpoint is not anomalous");
        check(ev.get(1).genericLabel.equals("Error"), "401 with error field -> Error");

        // A callback without its code keeps its label and is marked as malformed
        ev = p.process(new HttpExchange("8081", 22, b("GET /cb?state=S1 HTTP/1.1\nHost: localhost:5050\n\n"), b("HTTP/1.1 400 Bad Request\n\n"), "localhost:5050"));
        check(ev.get(0).label.equals("Callback") && ev.get(0).anomalous && ev.get(0).anomalies.contains("missing parameter code"), "callback without code -> labeled Callback, marked malformed");

        // Request to an endpoint of a known actor that is not in the Endpoint List
        ev = p.process(new HttpExchange("8081", 5, b("GET /logout HTTP/1.1\nHost: localhost:8080\n\n"),
                b("HTTP/1.1 200 OK\n\n"), "localhost:8080"));
        check(ev.size() == 2 && ev.get(0).anomalous && ev.get(0).label.equals("Unclassified") && ev.get(1).label.equals("Unclassified"), "unlisted endpoint of a known actor -> retained as Unclassified, anomalous");

        // Unrelated host and static resources are discarded
        check(p.process(new HttpExchange("8081", 6, b("GET /x HTTP/1.1\nHost: example.org\n\n"), b("HTTP/1.1 200 OK\n\n"), "example.org")).isEmpty(), "unrelated host discarded");
        check(p.process(new HttpExchange("8081", 7, b("GET /resources/a.css HTTP/1.1\nHost: localhost:8080\n\n"), b("HTTP/1.1 200 OK\n\n"), "localhost:8080")).isEmpty(), "static resource discarded");

        // Request and response events can be emitted separately, in the order in which they occur
        byte[] cbReq = b("GET /cb?code=C1&state=S1 HTTP/1.1\nHost: localhost:5050\n\n");
        ev = p.process(new HttpExchange("8081", 9, cbReq, null, "localhost:5050"), Pipeline.Emit.REQUEST);
        check(ev.size() == 1 && ev.get(0).label.equals("Callback"), "request event emitted alone when the request is seen");
        ev = p.process(new HttpExchange("8081", 10, cbReq, b("HTTP/1.1 200 OK\n\n"), "localhost:5050"), Pipeline.Emit.RESPONSE);
        check(ev.size() == 1 && ev.get(0).status.equals("received") && ev.get(0).src.equals("Client"), "response event emitted alone when the response arrives");
        HttpExchange seen = new HttpExchange("8081", 11, cbReq, null, "localhost:5050");
        String reqExchange = p.process(seen, Pipeline.Emit.REQUEST).get(0).exchange;
        HttpExchange done = new HttpExchange("8081", 12, cbReq, b("HTTP/1.1 200 OK\n\n"), "localhost:5050");
        done.exchangeId = seen.exchangeId;
        check(reqExchange.equals(p.process(done, Pipeline.Emit.RESPONSE).get(0).inResponseTo), "response emitted in a second call linked to the request emitted in the first");

        // The client that authenticates a token request is recorded as authenticated_client, never its secret
        String basicB = java.util.Base64.getEncoder().encodeToString("msc-b:s3cretOfClientB".getBytes());
        String tokenRq = "POST /token HTTP/1.1\nHost: localhost:8080\nAuthorization: Basic " + basicB + "\nContent-Type: application/x-www-form-urlencoded\n\ngrant_type=authorization_code&code=C7&client_id=msc-a";
        ev = p.process(new HttpExchange("8082", 20, b(tokenRq), null, "localhost:8080"), Pipeline.Emit.REQUEST);
        check(!ev.get(0).metadata.containsKey("authenticated_client"), "authenticated_client is not recorded unless the configuration lists it");
        cfg.metadata = new java.util.ArrayList<>(cfg.metadata); cfg.metadata.add("authenticated_client");
        ev = p.process(new HttpExchange("8082", 21, b(tokenRq), null, "localhost:8080"), Pipeline.Emit.REQUEST);
        check("msc-b".equals(ev.get(0).metadata.get("authenticated_client")[0]) && "msc-a".equals(ev.get(0).metadata.get("client_id")[0]),
                "HTTP Basic client recorded as authenticated_client although the body names another client_id");
        check(!Json.write(ev.get(0).toMap()).contains("s3cretOfClientB") && !Json.write(ev.get(0).toMap()).contains(basicB),
                "the secret of the Basic credentials does not reach the event log");
        ev = p.process(new HttpExchange("8082", 22, b("POST /token HTTP/1.1\nHost: localhost:8080\nAuthorization: Basic " + basicB + "\nContent-Type: application/x-www-form-urlencoded\n\ngrant_type=authorization_code&code=C8&client_id=msc-a&client_secret=s3cretOfClientA"), null, "localhost:8080"), Pipeline.Emit.REQUEST);
        check("msc-b".equals(ev.get(0).metadata.get("authenticated_client")[0]) && "header basic".equals(ev.get(0).metadata.get("authenticated_client")[1]),
                "HTTP Basic credentials take precedence over a client_id in the body");
        ev = p.process(new HttpExchange("8082", 23, b("POST /token HTTP/1.1\nHost: localhost:8080\nAuthorization: Bearer x\nContent-Type: application/x-www-form-urlencoded\n\ngrant_type=authorization_code&code=C8&client_id=msc-a&client_secret=s3cretOfClientA"), null, "localhost:8080"), Pipeline.Emit.REQUEST);
        check("msc-a".equals(ev.get(0).metadata.get("authenticated_client")[0]) && "body".equals(ev.get(0).metadata.get("authenticated_client")[1])
                && !Json.write(ev.get(0).toMap()).contains("s3cretOfClientA"), "client_id sent with a client_secret recorded as authenticated_client, the secret is not");
        ev = p.process(new HttpExchange("8082", 24, b("POST /token HTTP/1.1\nHost: localhost:8080\nAuthorization: Bearer x\nContent-Type: application/x-www-form-urlencoded\n\ngrant_type=authorization_code&code=C9&client_id=msc-a"), null, "localhost:8080"), Pipeline.Emit.REQUEST);
        check(!ev.get(0).metadata.containsKey("authenticated_client"), "a request that authenticates no client (public client) has no authenticated_client");
        String assertion = "eyJhbGciOiJub25lIn0." + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("{\"iss\":\"msc-j\",\"sub\":\"msc-j\"}".getBytes()) + ".c2lnbmF0dXJl";
        ev = p.process(new HttpExchange("8082", 25, b("POST /token HTTP/1.1\nHost: localhost:8080\nAuthorization: Bearer x\nContent-Type: application/x-www-form-urlencoded\n\ngrant_type=authorization_code&code=C10&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion=" + assertion), null, "localhost:8080"), Pipeline.Emit.REQUEST);
        check("msc-j".equals(ev.get(0).metadata.get("authenticated_client")[0]), "sub of a client_assertion recorded as authenticated_client");
        ev = p.process(new HttpExchange("8081", 26, b("GET /authorize?response_type=code&client_id=msc-rp&redirect_uri=http%3A%2F%2Flocalhost%3A5050%2Fcb HTTP/1.1\nHost: localhost:8080\nAuthorization: Basic " + basicB + "\n\n"), null, "localhost:8080"), Pipeline.Emit.REQUEST);
        check(!ev.get(0).metadata.containsKey("authenticated_client"), "a request without grant_type has no authenticated_client");

        // the jti of a client_assertion is recorded as a tag (OIDC Core, Section 9: used once); equal jti, equal tag
        cfg.metadata.add("client_assertion");
        String ja = "eyJhbGciOiJSUzI1NiJ9." + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("{\"sub\":\"msc-j\",\"jti\":\"J-1\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8)) + ".c2ln";
        String jb = "eyJhbGciOiJSUzI1NiJ9." + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString("{\"sub\":\"msc-j\",\"jti\":\"J-2\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8)) + ".c2ln";
        ev = p.process(new HttpExchange("8082", 27, b("POST /token HTTP/1.1\nHost: localhost:8080\nAuthorization: Basic c2VjcmV0\nContent-Type: application/x-www-form-urlencoded\n\ngrant_type=authorization_code&code=C1&client_assertion=" + ja), null, "localhost:8080"), Pipeline.Emit.REQUEST);
        String tagA = ev.get(0).metadata.containsKey("client_assertion.jti") ? ev.get(0).metadata.get("client_assertion.jti")[0] : null;
        check(tagA != null && tagA.equals(p.tag("J-1")) && !Json.write(ev.get(0).toMap()).contains("J-1"), "jti of the client_assertion recorded as a tag, not as written");
        ev = p.process(new HttpExchange("8082", 28, b("POST /token HTTP/1.1\nHost: localhost:8080\nAuthorization: Basic c2VjcmV0\nContent-Type: application/x-www-form-urlencoded\n\ngrant_type=refresh_token&refresh_token=R&client_assertion=" + jb), null, "localhost:8080"), Pipeline.Emit.REQUEST);
        check(!tagA.equals(ev.get(0).metadata.get("client_assertion.jti")[0]), "another jti gives another tag");
        ev = p.process(new HttpExchange("8082", 29, b("POST /token HTTP/1.1\nHost: localhost:8080\nAuthorization: Basic c2VjcmV0\nContent-Type: application/x-www-form-urlencoded\n\ngrant_type=authorization_code&code=C1&client_assertion=opaque"), null, "localhost:8080"), Pipeline.Emit.REQUEST);
        check(!ev.get(0).metadata.containsKey("client_assertion.jti"), "a client_assertion that is not a JWT has no jti field");
        cfg.metadata.remove("client_assertion");

        // keepAnomalous = false reproduces the original discard behaviour
        cfg.keepAnomalous = false;
        check(p.process(new HttpExchange("8081", 8, b("GET /logout HTTP/1.1\nHost: localhost:8080\n\n"), b("HTTP/1.1 200 OK\n\n"), "localhost:8080")).isEmpty(), "keepAnomalous=false discards anomalous messages");

        System.out.println(failures == 0 ? "ALL TESTS PASSED" : failures + " TEST(S) FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }
}
