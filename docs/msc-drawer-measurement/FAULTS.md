# Faults found during the measurement

Faults of MSC Logger, MSC Checker, the models, the harness or the labeling rules found during the measurement are recorded
here and not corrected (PROTOCOL.md, Section 0). One entry per fault: date (UTC), Client, run, symptom, files.

## F1 (2026-12-09, MSC Logger): token request with an HTTP/2 cleartext upgrade is not forwarded

- Client: spring-security-oauth2-client 7.2.0 (selection 8), trial login (`clients/org-springframework-security-spring-secu/trial/`).
- Symptom: the browser's callback times out; MSC Logger records the TokenRequest but no TokenResponse, its log shows
  `java.net.SocketTimeoutException: Read timed out`, and Keycloak records no code-to-token event.
- Diagnosis: the Client's HTTP client (`Java-http-client/21.0.13.1`) sends the token request with
  `Connection: Upgrade, HTTP2-Settings` and `Upgrade: h2c`. With the same container and a plain TCP forwarder that only
  logs the request headers in place of MSC Logger, Keycloak 26.4.0 answers `101 Switching Protocols` and the login
  completes (callback 302, page after login reached). Through MSC Logger the exchange hangs: MSC Logger does not handle
  the protocol switch.
- Not corrected (MSC Logger is frozen). Consequence: this Client cannot be measured with the frozen harness; it is
  listed in selection.md as not measurable, not as an excluded candidate.
