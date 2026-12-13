# pac4j-oidc CVE-2021-44878 / GHSA-xhw6-hjc9-679m (rerun3)

Package org.pac4j:pac4j-oidc. Affected 5.3.0 (range >= 5.0, < 5.3.1), fixed 5.3.1. The vulnerability: the Client
accepts an ID Token with `alg:none`. The 5.3.1 fix adds, in the `TokenValidator` CONSTRUCTOR, a refusal when unsigned
tokens are allowed and the response type returns an ID Token from the authorization endpoint.

## Configurations tried and the raw probe (probe-matrix.txt)
Minimal probe `src/main/java/probe/Probe.java` built against pac4j-oidc 5.3.0 and 5.3.1 (Maven, Java 11). For each
profile it reports whether the `TokenValidator` can be BUILT and whether it ACCEPTS a well-formed `alg:none` ID Token
(iss=http://idalg-idp, aud=rp, iat/exp set). Raw output:

| profile (configuration) | 5.3.0 start | 5.3.0 alg:none | 5.3.1 start | 5.3.1 alg:none |
|---|---|---|---|---|
| rs256-code (`setPreferredJwsAlgorithm(RS256)`, response type code) | OK | REJECT | OK | REJECT |
| code-unsigned (`setAllowUnsignedIdTokens(true)`, response type code) | OK | **ACCEPT** | OK | **ACCEPT** |
| idtoken-unsigned (`setAllowUnsignedIdTokens(true)`, response type id_token) | OK | ACCEPT | **FAIL (start-up)** | n/a |

5.3.1 start-up refusal (idtoken-unsigned): `TechnicalException: Unsigned ID tokens are not allowed: they must be
explicitly enabled on client side and the response_type used must return no ID Token from the authorization endpoint`.

## Reconstruction / PoC
The affected behaviour is a genuine PoC: 5.3.0 under `code-unsigned` accepts an `alg:none` ID Token. The MSC
token-presentation requirements (shipped `reference-token-presentation.json`, R4 alg=none, R5 no signature, R6
decision) flag such a token when it is presented to the consuming party; the sibling run
`_rs-work/idalg/pac4j-oidc-alg-none/` recorded R4/R5/R6 = 5/5 for the attack on 5.3.0 under this exact configuration
(raw `checker-report.json` there), consistent with this probe. No reconstruction of a different attack.

## Verdict: NOT-VERIFIABLE (fix is a fail-closed start-up refusal, not a running-SP message difference)
There is no configuration that (a) starts on 5.3.1 AND (b) exposes an HTTP-observable difference between the releases:
- `rs256-code`: safe on both (REJECT on both) - no separation.
- `code-unsigned`: the only configuration that both starts on 5.3.1 and reaches the vulnerable acceptance - but it
  behaves IDENTICALLY on both releases (ACCEPT on both). The 5.3.1 fix does not touch the code-flow path, so the
  running Client treats the presented alg:none token the same on 5.3.0 and 5.3.1.
- `idtoken-unsigned`: the configuration where the fix is active makes 5.3.1 REFUSE TO START (fail-closed). With no
  running fixed-release Client there is no fixed-release attack cell and no served conforming run, so the detection
  criterion (a requirement violated 5/5 on the affected attack and 0/5 on the fixed attack, conforming served) cannot
  be instantiated.

Hence the paper's passive detection criterion cannot distinguish the releases: the fix is a start-up refusal, which is
not a message of the flow. The advisory's acceptance of `alg:none` is reproduced and is flagged by R4/R5/R6, but
equally on both releases in the only configuration that runs on both. Status: NOT-VERIFIABLE (= NOT DETECTED under the
criterion), cause = fail-closed start-up fix.

Raw data: `probe-matrix.txt`, `src/main/java/probe/Probe.java`, `pom.xml`. Build trees and the Maven cache are in the
scratchpad, not the repo.
