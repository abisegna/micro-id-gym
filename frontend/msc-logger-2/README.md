# MSC Logger 2

Capture component of MSC Drawer, rewritten so that it implements the approach described in the paper
(Phases 1–2), and sends the enriched events to the unchanged MSC Drawer web app (Phase 3, rendering).

It replaces the original `msc-logger.jar` (Burp extension, May 2020) in `../pentesting-tools`, whose behaviour
differed from the paper in four ways:

| | Original logger (2020) | MSC Logger 2 |
|---|---|---|
| Interception (Phase 1) | Whitelist of substrings in host, headers, parameters, body | Endpoint List: host and path of each endpoint, with the actor exposing it |
| Relevance filtering (Phase 2) | None beyond the whitelist | Field Relevance Configuration: expected methods, content types, required headers |
| Messages that fail filtering | Discarded | Retained (`keepAnomalous`, default true) and marked anomalous, with the reasons: a message to a known endpoint keeps its label and is reported by MSC Checker as malformed; a message to an endpoint not in the list is `Unclassified` |
| Semantic labels | `METHOD host/path` or status code | Request, Response, Notification, Error, refined per protocol (e.g. AuthRequest, TokenRequest) |
| Sender of a request | Always `User Agent` | Actor bound to the proxy listener that received it (e.g. browser vs. Client back-channel) |
| Metadata | All parameters, no location | Configured protocol parameters, with their location (query, body, JSON, redirect, header); the `Authorization` header is masked, and the values of the parameters listed in `redact` (by default codes, tokens, client secrets and assertions, passwords, and PKCE verifiers) are replaced, before any output, by an HMAC-SHA256 tag under a random key kept in memory for one capture only, so that equal values in a capture still compare equal while tags cannot be recomputed from guessed values or linked across captures; by default the web app receives only the configured metadata parameters and headers, without the body (`exportAll` lifts this allowlist); other values, such as `state`, and secrets under other names are kept: treat the outputs as sensitive |
| Event log | None | Optional JSONL projection of the enriched events for MSC Checker (no raw headers or body); each response carries the identifier of its request (`inResponseTo`) |

## Automated conformance check (Phase 4)

`eu.fbk.msclogger.conformance.Checker` compares a run (the JSONL event log) against a reference model and
reports every deviation:

```
java -cp msc-logger-2.jar eu.fbk.msclogger.conformance.Checker config/reference-oidc-code-confidential.json events.jsonl
```

The reference model has three parts:

- **`transitions`:** the mandated messages, each with its label, sender, receiver, required fields, expected values, and field locations.
- **`auxiliary`:** the labels of implementation-specific messages that are allowed but not mandated, such as the login page.
- **`auxiliaryAfter`:** messages that are allowed after a given transition and are not part of the login, each with its label, the transition it follows, and the values and fields that identify it. The OIDC model declares a token request with `grant_type=refresh_token` after T5 (RFC 6749, Section 6): such a request and the response to it are accepted only once T5 has been observed.
- **`constraints`:** single-event constraints (`oneOf`), cross-event constraints (`equal`), and `absentIfViolated`. The last one states that a transition must not occur in a run in which a given constraint is violated; for example, no token request in a run whose callback has a mismatching `state`. It does not check the order of the two: order is checked separately. Each constraint is evaluated as pass, fail, or not evaluable. An `equal` constraint fails when its field is missing from an observed transition while the field it is compared with is present (for example, a callback without the `state` the Client sent), and when its field has a non-empty value while the field it is compared with is missing (for example, a callback with a `state` although the authorization request carried none); it is not evaluable when a transition was not observed or both fields are missing; a missing `state` therefore also triggers the `absentIfViolated` constraint that depends on it. The report states, for each failed constraint, what was expected and what was observed, and lists the constraints that could not be evaluated.

MSC Checker verifies four things:

- **Completeness:** every mandated transition is observed.
- **Order:** the observed transitions follow the reference order.
- **Absence of unauthorized transitions:** events that are unknown, duplicated, sent between the wrong actors, anomalous, or errors are reported.
- **Fields and constraints:** required fields, expected values and locations, and the constraints above hold.

Before matching, the capture is split into login sessions: an authorization request with a `state` not seen before opens a session; an event joins the session of its `state`, otherwise the session whose authorization response issued its code, otherwise (for a response) the session of its request, otherwise the only open session (one that has not yet observed the last transition). If several sessions are open, an event without correlators is left unbound, together with the response to it; if it is a transition of the model, the report lists it as `unbound:<label>` and the sessions in which that transition is missing do not report it as missing. A message before the authorization request that carries its `state` (the redirection of the Client) joins the session that the request opens. Only the authorization request binds a `state` and only the authorization response binds a code, so a forged `state` or an injected code stays in the session it attacks, and a reused `state` or code is reported as a repetition. The JSON report gives the session of every event (`assignment`, 0 if unbound). Consecutive or concurrent logins are therefore checked separately. A session in which only the first transition was observed and which is followed by another session is an attempt that the user abandoned: its missing transitions are not reported, and the JSON report lists it in `abandoned`. Within a session, matching is linear: each event is matched to the first unmatched transition with the same label, and a repetition of the first transition with the same values before the second (a reloaded authorization request) is accepted as a retry. A transition that the model declares as a redirection (`"redirect": true`, the authorization response of the IdP models) is not matched by a response whose status is not 3xx and whose `Location` is an HTTP header: such a response does not send the user agent anywhere, and it is checked as a generic response or error. Other branches and loops, and the content of opaque tokens such as the claims of the ID Token, are not handled.

Requirement identifiers carry the party and the protocol they constrain: `C` the Client in OAuth and OIDC, `S` the Client (SP) in SAML, `W` the relying party in WS-Federation, `R` the party to which a token is presented, `I` the IdP.

**WS-Federation.** The Logger reads the sign-in response of the passive requestor profile (`wresult`) and applies to the SAML 2.0 assertion in its `RequestSecurityTokenResponse` the signature analysis of SAML; `config/reference-wsfed-sso.json` is the model. Tokens in SAML 1.1 are not handled.

**Signed subject (SAML, WS-Federation).** With `SignedSubjectNameID` in the configured metadata, the Logger records the `NameID` of the Subject of the Assertion that a valid signature covers; S26 and W7 compare it with the account that the application serves.

**Presented tokens.** With a `presentedTokens` section in the configuration (`bearer`, `cookies`, `headers`, `params`, `json`, `actors`, `jwks`), the Logger records, for a request that presents a JWT to one of the actors, the claims and header fields of the token (`presented_token.*`: `aud`, `iss`, validity, `alg`, signature status under the keys of `jwks`), never its value. A model with a `presentation` block (`config/reference-token-presentation.json`, R1 to R6) is checked on every presentation and its response, also in a capture that contains no login. Opaque and encrypted tokens are recorded as such and their requirements are not evaluable. The kind of the token (`presented_token.kind`: access, refresh, id, logout, other) is read from the `typ` header (RFC 9068, Section 4), the `token_use` claim or the `typ` claim; for a JWT that carries none of them, it is the role the token had at issuance, if a token response of the same capture returned the same value as `access_token` or `refresh_token` (RFC 6749, Section 5.1). `presented_token.kind_source` records what decided it (`header typ`, `claim token_use`, `claim typ`, `issuance`, `none`). The `json` list gives the fields (dotted paths) of a JSON request body whose string value is the token, e.g. `"json": ["token"]` for a body `{"token": "..."}`; the body is parsed only when this list is not empty, and a body that is not JSON records nothing.

**Use of a grant at the authorization server.** The IdP model of the code flow (`config/reference-oidc-idp-code.json`) checks every token request of a session with its response, also the repeated ones: I14 (`singleUse`) fails if a code already redeemed is answered with tokens again; I15 (`maxAge`) fails if a code presented more than `seconds` (600, the maximum that RFC 6749, Section 4.1.2 recommends) after the authorization response that issued it is answered with tokens, using the times of the capture; I16 (`clientAuthenticated`) fails if a refresh request without client authentication is answered with tokens although the client authenticated in T4 (not evaluable for a public client or without a refresh request). The model accepts a refresh request after T5 as a follow-up. The Logger replaces a secret also where it occurs inside the value of another recorded field, such as the authorization code in the URL of a recorded `Location`.

**The authenticated client of a token request.** If `metadata` lists `authenticated_client`, a request with `grant_type` gets that field: the user name of the HTTP Basic credentials, otherwise the `client_id` sent with a `client_secret`, otherwise the `sub` of a `client_assertion`; the secret is never recorded and the field is absent when the request authenticates no client. It is recorded also when the body names a client, because the two can differ. I2b of the IdP model compares it with the client of the authorization request and I3b requires that no token follows a mismatch (RFC 6749, Sections 4.1.3 and 10.5); both are not evaluable when the field is absent.

**Scope of a presented token.** R8 of `config/reference-token-presentation.json` checks that the `scope` claim of a presented JWT access token contains every scope that the deployment requires for the request path: `presentation.requiredScopes` maps a path (exact, or a prefix ending with `*`, optionally preceded by the method) to a space-delimited list of scopes (RFC 6749, Section 7). It is not evaluable when the map is empty (the default), for a path with no entry, for a token without the claim and for an opaque token. R6 lists R8: a presentation whose scope does not cover the resource must not be served.

**HTTP/2 and gRPC.** With `"http2": true` the standalone proxy also records HTTP/2 connections (RFC 9113): in cleartext with prior knowledge inside a `CONNECT` tunnel, over TLS when the client selects the ALPN identifier `h2` (with a `tls` section), and in cleartext sent directly to a listener that has an entry in `"upstreams": {"<listener port>": "host:port"}` (for a client without a proxy setting, e.g. a gRPC client that is given the listener as the address of the server). The frames are relayed unchanged and a copy is decoded (HPACK, RFC 7541); each stream is recorded as the equivalent HTTP/1.1 request and response, so the same endpoints, labels, metadata, redaction and `presentedTokens` apply: a gRPC call is a `POST` whose path is the method, its bearer token is the `authorization` field, and `grpc-status` / `grpc-message` of the trailer section are response fields that can be listed in `metadata`. A refused gRPC call has HTTP status 200: a presentation model declares it as a denial with `"deniedValues": {"grpc-status": "[1-9]\\d*"}` in its `presentation` block (a response in which the field matches the regular expression is a denial). Without `http2` the proxy behaves as before.

## Build and test

```
./build.sh
```

This needs JDK 11 or later. The legacy Burp Extender API interfaces are taken from the original jar at compile time only. The script produces `msc-logger-2.jar` and runs the tests in `test/`.

## Configuration

`config/oidc-example.json` is an example for an OIDC deployment with an authorization server on `localhost:8080` and a Client on `localhost:5050`. The fields are:

- **`listeners`:** maps each proxy listener port to the actor whose traffic it receives. For example, `8081` is the browser, i.e. the User-Agent, and `8082` is the Client, whose HTTP client must be configured to use that port as its proxy for back-channel requests.
- **`endpoints`:** the Endpoint List. Each entry has the actor, host, and path, and the Field Relevance Configuration of that endpoint: `methods`, `contentTypes`, `requiredHeaders`.
- **`labels`:** protocol-specific refinements of the generic labels. The first matching rule applies, matched by generic label, path, and `requiredParams`, the parameters that identify the message. `mandatoryParams` are parameters the message must carry: if one is missing, the message keeps its label and is marked as malformed, so that a missing field does not change the type of the message.
- **`metadata`:** the protocol parameters to extract.
- **`webapp` and `sessionId`:** where to send the events. The session is the one entered in the web app.
- **`eventLog`:** optional JSONL projection of the enriched events for MSC Checker: identifier, actors, labels, HTTP summary, timestamp, direction, relevance failures, and configured metadata, after redaction (see `redact`).
- **`redact`:** the parameters whose values are replaced by a keyed tag before any output; `[]` turns redaction off.
- **`samlSignerCertificates`:** optional list of X.509 certificate files (PEM or DER, relative to this file) of the IdPs that the deployment trusts to sign SAML Responses of the HTTP-Redirect binding. The Redirect binding carries the signature as a query parameter (SAML Bindings, Section 3.4.4.1), verified by the Logger with these certificates over the query string as sent; the Checker then accepts the signer only if its fingerprint is in the model's `trustedSigners`. Without it, a Redirect Response is recorded with no valid signature. The HTTP-POST binding does not use it.
- **`exportAll`:** `false` by default: the web app receives only the parameters and headers listed in `metadata`, without the body; `true` also sends the other parameters, the headers except `Authorization` and cookies, and up to 4,000 characters of the body.

## Run

**In Burp Suite:**
1. Load `msc-logger-2.jar` as a Java extension (Extender → Extensions → Add).
2. Set `MSC_LOGGER_CONFIG` to the configuration file before starting Burp, or place it at `~/msc-logger.json`.
3. Add one proxy listener per entry of `listeners`, e.g. `127.0.0.1:8081` and `127.0.0.1:8082`.

**Standalone:** a forward proxy for HTTP and, with a `tls` section in the configuration, for HTTPS. For HTTPS the
proxy answers `CONNECT`, terminates TLS towards the client with the certificate of a PKCS#12 test keystore (which the
clients must trust), and connects to the server over TLS, trusting the configured CA certificate and checking the host
name. The keystore password is read from the environment variable `MSC_LOGGER_TLS_PASSWORD`.

```
"tls": { "keystore": "tls/certs/leaf.p12", "trust": "tls/certs/ca.pem" }
```

```
java -cp msc-logger-2.jar eu.fbk.msclogger.StandaloneProxy config/oidc-example.json
```

**Non-serialized proxy mode (opt-in, `--no-serialize`).** By default the proxy logs each HTTP/1.1 request before it
forwards it, and the logging step is synchronized: concurrent requests leave the proxy one at a time, so a behaviour
that needs requests to reach the server together (e.g. a race on a single-use authorization code, RFC 6749,
Section 4.1.2) cannot occur through it. With the option, a request is forwarded without waiting for the logging
pipeline; its events are handed, in the order in which the proxy sees the messages, to one recording thread. The
events have the same schema. Without the option the proxy behaves as before. Results obtained with the option must be
labelled "non-serialized proxy mode". The HTTP/2 relay is not affected by the option.

```
java -cp msc-logger-2.jar eu.fbk.msclogger.StandaloneProxy config/oidc-example.json --no-serialize
```

The Burp adapter has been compiled against the Extender API but not yet run inside Burp.
