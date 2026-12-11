### I1 Pocket ID CVE-2026-28512 (v2.3.0 affected / v2.4.0 fixed)

- OAuch (138/138 tests); tests closest to the flaw (affected / fixed): RedirectUriFullyMatchedTest: OK / OK; RedirectUriPathMatchedTest: OK / OK; RedirectUriConfusionTest: absent / absent; InvalidRedirectTest: skip / skip; AutomaticRedirectInvalidResponseTypeTest: absent / absent; AutomaticRedirectInvalidScopeTest: absent / absent; IsResponseTypeCheckedTest: NOT / NOT
  - differing verdicts: TokenEndpoint.IsCodeBoundToClientTest: NOT / OK
- Conformance suite (36/36 modules); tests closest to the flaw (affected / fixed): oidcc-basic/oidcc-ensure-registered-redirect-uri: WAITING (stopped) / WAITING (stopped); oidcc/oidcc-redirect-uri-query-added: WAITING (stopped) / WAITING (stopped); oidcc-basic/oidcc-prompt-none-not-logged-in: WAITING (stopped) / WAITING (stopped); oidcc-basic/oidcc-response-type-missing: FINISHED/FAILED / FINISHED/FAILED; oidcc-basic/oidcc-ensure-request-object-with-redirect-uri: WAITING (stopped) / WAITING (stopped)
  - differing verdicts: none

### I2 Pocket ID CVE-2026-28513 (v2.3.0 affected / v2.4.0 fixed)

- OAuch (138/138 tests); tests closest to the flaw (affected / fixed): IsCodeBoundToClientTest: NOT / OK; MultipleCodeExchangesTest: OK / OK; RedirectUriCheckedTest: NOT / NOT
  - differing verdicts: TokenEndpoint.IsCodeBoundToClientTest: NOT / OK
- Conformance suite (36/36 modules); tests closest to the flaw (affected / fixed): oidcc-basic/oidcc-codereuse: FINISHED/FAILED / FINISHED/FAILED; oidcc-basic/oidcc-codereuse-30seconds: WAITING (stopped) / WAITING (stopped); oidcc-basic/oidcc-server: FINISHED/WARNING / FINISHED/WARNING
  - differing verdicts: none

### I3 Pocket ID CVE-2026-55834 (v2.8.0 affected / v2.9.0 fixed)

- OAuch (138/138 tests); tests closest to the flaw (affected / fixed): RedirectUriFullyMatchedTest: OK / OK; RedirectUriPathMatchedTest: OK / OK; RedirectUriConfusionTest: absent / absent; InvalidRedirectTest: skip / skip; AutomaticRedirectInvalidResponseTypeTest: absent / absent; AutomaticRedirectInvalidScopeTest: absent / absent; IsResponseTypeCheckedTest: NOT / NOT
  - differing verdicts: none
- Conformance suite (36/36 modules); tests closest to the flaw (affected / fixed): oidcc-basic/oidcc-ensure-registered-redirect-uri: WAITING (stopped) / WAITING (stopped); oidcc/oidcc-redirect-uri-query-added: WAITING (stopped) / WAITING (stopped); oidcc-basic/oidcc-prompt-none-not-logged-in: FINISHED/PASSED / FINISHED/PASSED; oidcc-basic/oidcc-response-type-missing: FINISHED/FAILED / FINISHED/FAILED; oidcc-basic/oidcc-ensure-request-object-with-redirect-uri: WAITING (stopped) / WAITING (stopped)
  - differing verdicts: oidcc-basic/oidcc-codereuse-30seconds: WAITING (stopped) / FINISHED/FAILED; oidcc-basic/oidcc-refresh-token: FINISHED/FAILED / WAITING (stopped)

### I4 Tinyauth CVE-2026-32245 (v5.0.2 affected / v5.0.3 fixed)

- OAuch (138/138 tests); tests closest to the flaw (affected / fixed): IsCodeBoundToClientTest: NOT / OK; MultipleCodeExchangesTest: OK / OK; RedirectUriCheckedTest: OK / OK
  - differing verdicts: TokenEndpoint.IsCodeBoundToClientTest: NOT / OK; TokenEndpoint.UnrecognizedParameterAllowedTest: NOT / OK
- Conformance suite (36/36 modules); tests closest to the flaw (affected / fixed): oidcc-basic/oidcc-codereuse: FINISHED/PASSED / FINISHED/PASSED; oidcc-basic/oidcc-codereuse-30seconds: FINISHED/WARNING / WAITING (stopped); oidcc-basic/oidcc-server: FINISHED/PASSED / FINISHED/PASSED
  - differing verdicts: oidcc-basic/oidcc-codereuse-30seconds: FINISHED/WARNING / WAITING (stopped); oidcc-basic/oidcc-login-hint: FINISHED/PASSED / WAITING (stopped); oidcc-basic/oidcc-max-age-10000: FINISHED/FAILED / WAITING (stopped)

### I5 @node-oauth/oauth2-server CVE-2026-41213 (5.2.1 affected / 5.3.0 fixed)

- OAuch (120/120 tests); tests closest to the flaw (affected / fixed): IsPkceImplementedTest: OK / OK; ShortVerifierTest: NOT / OK; IsPkceTokenDowngradeDetectedTest: OK / OK; MultipleCodeExchangesTest: OK / OK
  - differing verdicts: Features.PlainPkceTest: OK / NOT; Pkce.ShortVerifierTest: NOT / OK
- Conformance suite (3/3 modules); tests closest to the flaw (affected / fixed): oidcc-basic/oidcc-server: INTERRUPTED/FAILED / INTERRUPTED/FAILED; oidcc-basic/oidcc-ensure-request-with-valid-pkce-succeeds: INTERRUPTED/FAILED / INTERRUPTED/FAILED; oidcc-basic/oidcc-codereuse: INTERRUPTED/FAILED / INTERRUPTED/FAILED
  - differing verdicts: none

### I8 Authlib CVE-2026-44681 (1.6.11 affected / 1.6.12 fixed)

- OAuch (138/138 tests); tests closest to the flaw (affected / fixed): RedirectUriFullyMatchedTest: OK / OK; RedirectUriPathMatchedTest: OK / OK; RedirectUriConfusionTest: absent / absent; InvalidRedirectTest: skip / skip; AutomaticRedirectInvalidResponseTypeTest: absent / absent; AutomaticRedirectInvalidScopeTest: absent / absent; IsResponseTypeCheckedTest: OK / OK
  - differing verdicts: none
- Conformance suite (43/43 modules); tests closest to the flaw (affected / fixed): oidcc-basic/oidcc-ensure-registered-redirect-uri: WAITING (stopped) / WAITING (stopped); oidcc-implicit/oidcc-ensure-registered-redirect-uri: WAITING (stopped) / WAITING (stopped); oidcc-implicit/oidcc-ensure-registered-redirect-uri#2: WAITING (stopped) / WAITING (stopped); oidcc/oidcc-redirect-uri-query-added: INTERRUPTED/FAILED / INTERRUPTED/FAILED; oidcc-basic/oidcc-prompt-none-not-logged-in: FINISHED/FAILED / FINISHED/FAILED; oidcc-implicit/oidcc-prompt-none-not-logged-in: FINISHED/FAILED / FINISHED/FAILED; oidcc-implicit/oidcc-prompt-none-not-logged-in#2: FINISHED/FAILED / FINISHED/FAILED; oidcc-basic/oidcc-response-type-missing: FINISHED/PASSED / FINISHED/PASSED; oidcc-implicit/oidcc-response-type-missing: FINISHED/PASSED / FINISHED/PASSED; oidcc-basic/oidcc-ensure-request-object-with-redirect-uri: WAITING (stopped) / WAITING (stopped)
  - differing verdicts: oidcc-basic/oidcc-codereuse-30seconds: FINISHED/FAILED / WAITING (stopped)

### I9 Authlib CVE-2026-41479 (1.6.9 affected / 1.6.10 fixed)

- OAuch (138/138 tests); tests closest to the flaw (affected / fixed): RedirectUriFullyMatchedTest: OK / OK; RedirectUriPathMatchedTest: OK / OK; RedirectUriConfusionTest: absent / absent; InvalidRedirectTest: skip / skip; AutomaticRedirectInvalidResponseTypeTest: absent / absent; AutomaticRedirectInvalidScopeTest: absent / absent; IsResponseTypeCheckedTest: OK / OK
  - differing verdicts: none
- Conformance suite (43/43 modules); tests closest to the flaw (affected / fixed): oidcc-basic/oidcc-ensure-registered-redirect-uri: WAITING (stopped) / WAITING (stopped); oidcc-implicit/oidcc-ensure-registered-redirect-uri: WAITING (stopped) / WAITING (stopped); oidcc-implicit/oidcc-ensure-registered-redirect-uri#2: WAITING (stopped) / WAITING (stopped); oidcc/oidcc-redirect-uri-query-added: INTERRUPTED/FAILED / INTERRUPTED/FAILED; oidcc-basic/oidcc-prompt-none-not-logged-in: FINISHED/FAILED / FINISHED/FAILED; oidcc-implicit/oidcc-prompt-none-not-logged-in: FINISHED/FAILED / FINISHED/FAILED; oidcc-implicit/oidcc-prompt-none-not-logged-in#2: FINISHED/FAILED / FINISHED/FAILED; oidcc-basic/oidcc-response-type-missing: FINISHED/PASSED / FINISHED/PASSED; oidcc-implicit/oidcc-response-type-missing: FINISHED/PASSED / FINISHED/PASSED; oidcc-basic/oidcc-ensure-request-object-with-redirect-uri: WAITING (stopped) / WAITING (stopped)
  - differing verdicts: none

### I10 Spring Authorization Server CVE-2026-41008 (1.5.7 affected / 1.5.8 fixed)

- OAuch (138/138 tests); tests closest to the flaw (affected / fixed): RedirectUriFullyMatchedTest: OK / OK; RedirectUriPathMatchedTest: OK / OK; RedirectUriConfusionTest: absent / absent; InvalidRedirectTest: skip / skip; AutomaticRedirectInvalidResponseTypeTest: absent / absent; AutomaticRedirectInvalidScopeTest: absent / absent; IsResponseTypeCheckedTest: OK / OK
  - differing verdicts: none
- Conformance suite (36/36 modules); tests closest to the flaw (affected / fixed): oidcc-basic/oidcc-ensure-registered-redirect-uri: WAITING (stopped) / WAITING (stopped); oidcc/oidcc-redirect-uri-query-added: WAITING (stopped) / WAITING (stopped); oidcc-basic/oidcc-prompt-none-not-logged-in: FINISHED/PASSED / FINISHED/PASSED; oidcc-basic/oidcc-response-type-missing: WAITING (stopped) / WAITING (stopped); oidcc-basic/oidcc-ensure-request-object-with-redirect-uri: WAITING (stopped) / WAITING (stopped)
  - differing verdicts: none

### I11 @better-auth/oauth-provider GHSA-p2fr-6hmx-4528 (1.6.11 affected / 1.7.0 fixed)

- OAuch (138/138 tests); tests closest to the flaw (affected / fixed): IsCodeBoundToClientTest: skip / skip; MultipleCodeExchangesTest: OK / OK; RedirectUriCheckedTest: OK / OK
  - differing verdicts: TokenEndpoint.HasCacheControlHeaderTest: NOT / OK; TokenEndpoint.HasPragmaHeaderTest: NOT / OK; TokenEndpoint.TokenValidAfterMultiExchangeTest: NOT / OK
- Conformance suite (36/36 modules); tests closest to the flaw (affected / fixed): oidcc-basic/oidcc-codereuse: INTERRUPTED/FAILED / INTERRUPTED/FAILED; oidcc-basic/oidcc-codereuse-30seconds: INTERRUPTED/FAILED / INTERRUPTED/FAILED; oidcc-basic/oidcc-server: INTERRUPTED/FAILED / INTERRUPTED/FAILED
  - differing verdicts: oidcc-basic/oidcc-response-type-missing: WAITING (stopped) / FINISHED/PASSED; oidcc-basic/oidcc-scope-address: INTERRUPTED/FAILED / FINISHED/SKIPPED; oidcc-basic/oidcc-scope-all: INTERRUPTED/FAILED / FINISHED/SKIPPED; oidcc-basic/oidcc-scope-phone: INTERRUPTED/FAILED / FINISHED/SKIPPED; oidcc-basic/oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported: INTERRUPTED/FAILED / FINISHED/SKIPPED; oidcc/oidcc-redirect-uri-query-added: INTERRUPTED/FAILED / WAITING (stopped)

### I12 Authorizer CVE-2026-54072 (2.0.1 affected / 2.1.0 fixed)

- OAuch (138/138 tests); tests closest to the flaw (affected / fixed): RedirectUriFullyMatchedTest: OK / OK; RedirectUriPathMatchedTest: OK / OK; RedirectUriConfusionTest: absent / absent; InvalidRedirectTest: skip / skip; AutomaticRedirectInvalidResponseTypeTest: absent / absent; AutomaticRedirectInvalidScopeTest: absent / absent; IsResponseTypeCheckedTest: OK / OK
  - differing verdicts: none
- Conformance suite (36/36 modules); tests closest to the flaw (affected / fixed): oidcc-basic/oidcc-ensure-registered-redirect-uri: WAITING (stopped) / WAITING (stopped); oidcc/oidcc-redirect-uri-query-added: INTERRUPTED/FAILED / INTERRUPTED/FAILED; oidcc-basic/oidcc-prompt-none-not-logged-in: WAITING (stopped) / WAITING (stopped); oidcc-basic/oidcc-response-type-missing: FINISHED/FAILED / FINISHED/FAILED; oidcc-basic/oidcc-ensure-request-object-with-redirect-uri: WAITING (stopped) / WAITING (stopped)
  - differing verdicts: none

### I13 Backstage auth backend CVE-2026-73563 (1.52.1 affected / 1.53.0 fixed)

- OAuch (138/138 tests); tests closest to the flaw (affected / fixed): RedirectUriFullyMatchedTest: OK / OK; RedirectUriPathMatchedTest: OK / OK; RedirectUriConfusionTest: absent / absent; InvalidRedirectTest: skip / skip; AutomaticRedirectInvalidResponseTypeTest: absent / absent; AutomaticRedirectInvalidScopeTest: absent / absent; IsResponseTypeCheckedTest: OK / OK
  - differing verdicts: TokenEndpoint.ClientSecretEntropyMinReqTest: NOT / OK; TokenEndpoint.ClientSecretEntropySugReqTest: skip / NOT
- Conformance suite (36/36 modules); tests closest to the flaw (affected / fixed): oidcc-basic/oidcc-ensure-registered-redirect-uri: WAITING (stopped) / WAITING (stopped); oidcc/oidcc-redirect-uri-query-added: WAITING (stopped) / WAITING (stopped); oidcc-basic/oidcc-prompt-none-not-logged-in: FINISHED/FAILED / FINISHED/FAILED; oidcc-basic/oidcc-response-type-missing: WAITING (stopped) / WAITING (stopped); oidcc-basic/oidcc-ensure-request-object-with-redirect-uri: WAITING (stopped) / WAITING (stopped)
  - differing verdicts: none

### I14 Medplum CVE-2026-53728 (5.1.5 affected / 5.1.6 fixed)

- OAuch (138/138 tests); tests closest to the flaw (affected / fixed): RedirectUriFullyMatchedTest: OK / OK; RedirectUriPathMatchedTest: OK / OK; RedirectUriConfusionTest: absent / absent; InvalidRedirectTest: skip / skip; AutomaticRedirectInvalidResponseTypeTest: absent / absent; AutomaticRedirectInvalidScopeTest: absent / absent; IsResponseTypeCheckedTest: OK / OK
  - differing verdicts: none
- Conformance suite (36/36 modules); tests closest to the flaw (affected / fixed): oidcc-basic/oidcc-ensure-registered-redirect-uri: WAITING (stopped) / WAITING (stopped); oidcc/oidcc-redirect-uri-query-added: WAITING (stopped) / WAITING (stopped); oidcc-basic/oidcc-prompt-none-not-logged-in: FINISHED/PASSED / FINISHED/PASSED; oidcc-basic/oidcc-response-type-missing: FINISHED/PASSED / FINISHED/PASSED; oidcc-basic/oidcc-ensure-request-object-with-redirect-uri: WAITING (stopped) / WAITING (stopped)
  - differing verdicts: none

### I15 Authlib CVE-2026-114619 (1.8.0 affected / 1.9.0 fixed)

- OAuch (138/138 tests); tests closest to the flaw (affected / fixed): IdTokenFlowSupportedTest: OK / OK; IsResponseTypeCheckedTest: OK / OK; RedirectUriPathMatchedTest: OK / OK
  - differing verdicts: none
- Conformance suite (43/43 modules); tests closest to the flaw (affected / fixed): oidcc-basic/oidcc-ensure-registered-redirect-uri: WAITING (stopped) / WAITING (stopped); oidcc-implicit/oidcc-ensure-registered-redirect-uri: WAITING (stopped) / WAITING (stopped); oidcc-implicit/oidcc-ensure-registered-redirect-uri#2: WAITING (stopped) / WAITING (stopped); oidcc/oidcc-redirect-uri-query-added: INTERRUPTED/FAILED / INTERRUPTED/FAILED; oidcc-basic/oidcc-prompt-none-not-logged-in: FINISHED/FAILED / FINISHED/FAILED; oidcc-implicit/oidcc-prompt-none-not-logged-in: FINISHED/FAILED / FINISHED/FAILED; oidcc-implicit/oidcc-prompt-none-not-logged-in#2: FINISHED/FAILED / FINISHED/FAILED; oidcc-basic/oidcc-response-type-missing: FINISHED/PASSED / FINISHED/PASSED; oidcc-implicit/oidcc-response-type-missing: FINISHED/PASSED / FINISHED/PASSED; oidcc-basic/oidcc-ensure-request-object-with-redirect-uri: WAITING (stopped) / WAITING (stopped)
  - differing verdicts: oidcc-basic/oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported: WAITING (stopped) / FINISHED/FAILED

