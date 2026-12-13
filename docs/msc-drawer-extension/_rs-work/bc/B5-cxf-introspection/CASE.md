# B5, Apache CXF TokenIntrospectionService answers without authorization (GHSA-542g-m3fx-q86f, CVE-2026-50623)

Verdict: **DETECTED** (N2 with N1: 5/5 attack runs on 4.2.1, 0/5 on 4.2.2; the 10 conforming runs report no
violation). Numbers are in `verdicts.txt`, computed from `runs/*/checker-report.json`.

- Releases: Maven Central `cxf-rt-rs-security-oauth2` 4.2.1 (affected) and 4.2.2 (fixed), Java 17, CXF's own
  `TokenIntrospectionService` with default settings on Jetty (`app/AsMain.java`, in-memory provider).
- Model: shipped `reference-oauth-introspection.json`, unchanged (N1 uses the default field, the Authorization header).
- Conforming run: `POST /introspect` with the HTTP Basic credentials of the protected resource; 200, `active: true`.
- Attack run (the advisory's): the same request without credentials. 4.2.1 answers 200 with `active: true` and the
  token's client and user; 4.2.2 answers 401.
- The difference between the releases, read in the bytecode of `checkSecurityContext`: 4.2.1 builds the
  NotAuthorizedException and drops it (`pop`), 4.2.2 throws it (`athrow`).

## Caveats

1. The deployment is the one the advisory names: no authentication in front of the service. A request filter
   validates HTTP Basic credentials when they are present and sets the principal; a request without credentials
   reaches the service, whose own check is the flawed one. A deployment that rejects unauthenticated requests before
   the service is not affected and would show no difference.
2. N1 is a requirement on the request and is violated in the attack runs of both releases; N2 separates the releases.
3. N1 reads the Authorization header only. A deployment that authenticates the caller in the body or with mutual TLS
   must name another field or cannot be checked (stated in the model description).
