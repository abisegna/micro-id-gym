# Item 1: HTTP/2 capture in the Logger; oxia GHSA-fhvp-9hcj-6m33 (CVE-2026-40946), 0.16.1 vs 0.16.2

## Tool change
- `frontend/msc-logger-2/src/eu/fbk/msclogger/Http2.java` (new): relay of HTTP/2 frames with a passive decoder (frames of
  RFC 9113, Section 6; HPACK of RFC 7541 with the static table of Appendix A and the Huffman code of Appendix B, both
  generated from / compared with the RFC Editor text). A stream is handed to the unchanged `Pipeline` as the
  equivalent HTTP/1.1 messages.
- `StandaloneProxy`, `Config`: `"http2": true` (off by default) and `"upstreams"`; three carriers: cleartext with prior
  knowledge on a listener with an upstream, cleartext inside CONNECT, TLS with ALPN `h2` inside CONNECT.
- `Checker`: `presentation.deniedValues` (a response field whose value matches a regular expression is a denial),
  needed because a refused gRPC call has HTTP status 200 and `grpc-status` 16 or 7.
- Test `Http2Test` (26 checks): RFC 7541 Appendix C.4 and C.6 vectors, a gRPC-style exchange through the relay
  (CONTINUATION, padding, dynamic table across streams, trailers-only response), the Checker with `deniedValues`.

## Clauses (read on rfc-editor.org on 2026-12-13)
- RFC 9113, Section 3.3 (https://www.rfc-editor.org/rfc/rfc9113.txt): "A client that knows that a server supports
  HTTP/2 can establish a TCP connection and send the connection preface (Section 3.4) followed by HTTP/2 frames."
- RFC 9113, Section 3.2: "A client that makes a request to an "https" URI uses TLS [TLS13] with the ALPN extension
  [TLS-ALPN]." and Section 3.1: the string "h2" identifies HTTP/2 over TLS.
- RFC 9113, Section 8.3.1: the request pseudo-header fields ":method", ":scheme", ":authority", ":path";
  Section 8.3.2: "a single ":status" pseudo-header field is defined that carries the HTTP status code field".
- RFC 6750, Section 2.1 (https://www.rfc-editor.org/rfc/rfc6750.txt): the bearer token is sent in the
  "Authorization" request header field with the "Bearer" scheme (the `authorization` metadata of a gRPC call is this
  header field of the HTTP/2 request).
- The meaning of `grpc-status` is defined by the gRPC project ("gRPC over HTTP2"), not by an RFC or OASIS text; it is
  used only as the deployment's indication of a refused call (`deniedValues` in `model.json`), like `servedStatus`.

## Checks of the capture (independent implementations)
- grpc-go client and the oxia servers (h2c, prior knowledge, listener with upstream): 20 runs below.
- curl 8.7.1 / nghttp2 against the test Keycloak 26.4.0 through the Logger: TLS with ALPN h2 (`http_version=2`,
  status 200) and h2c inside CONNECT (`http_version=2`, status 200). The two events of the token request over
  HTTP/2+TLS equal those of the same request over HTTP/1.1+TLS (ids, timestamps and HMAC tags aside).
- HTTP/1.1 path: the same token request through the HEAD jar and the new jar gives equal events (same exclusions).

## Runs (2026-12-13)
Own Keycloak (`quay.io/keycloak/keycloak:26.4.0`, 127.0.0.1:11300, realm `msc-rs-backlog`), clients `oxia-app`
(audience mapper `oxia-app`) and `other-app`. oxia release binaries v0.16.1 and v0.16.2 (darwin-arm64) on
11301-11306, `allowedAudiences: oxia-app`. The cluster configuration gives the clients the Logger listener
(127.0.0.1:11307) as public address, so every client connection passes through the Logger (`start_oxia.sh`,
`run_case.sh`, `logger-config.json`). Driver: the Go client of `_rs-work/hard/oxia/driver` (oxia client v0.16.1).
Conforming = token of `oxia-app` (aud oxia-app, account). Attack = the advisory's token: a valid token of the same
issuer for another client (`other-app`, aud account).

Verdicts from the raw `runs/*/checker-report.json` (`tabulate.py`, output in `verdicts.txt`):

| release | conforming (5) | attack (5) |
|---|---|---|
| 0.16.1 (affected) | no code 5/5 | `constraint:R1` 5/5; R6 pass 5/5 (grpc-status 16, "forbidden audience") |
| 0.16.2 (fixed) | no code 5/5 | `constraint:R1` 5/5; R6 pass 5/5 (grpc-status 16, "forbidden audience") |

## Verdict: not reproduced (no behaviour to detect), now measured by the Checker
The capture and the check work: the presentation of the foreign-audience token is recorded and R1 is violated in
every attack run. R6 (the requirement on the party) passes on BOTH releases because the affected release refuses the
token too: `Authenticate()` in `oxiad/common/rpc/auth/oidc.go` checks the audience against `allowedAudiences` after
`Verify`. The file of v0.16.2 differs from v0.16.1 only by two comment blocks (diff of the two tags, 2026-12-13):
`SkipClientIDCheck: true` is still set and the decision is the same. The advisory's bypass is therefore not
observable between these two releases, with or without the Logger; this is not a miss of a requirement.
The `attackB` token of the earlier attempt (aud contains `oxia-app`) is a conforming token and was not rerun.

## Not done
- gRPC over TLS with a real gRPC client (ALPN h2 was checked with curl and Keycloak only).
- HTTP/2 server push and the `h2c` Upgrade of HTTP/1.1 (removed by RFC 9113) are relayed/ignored, not recorded.
