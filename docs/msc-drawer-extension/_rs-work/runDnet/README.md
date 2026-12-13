# runDnet — the three class D .NET-toolchain cases (NOT-RUN-PLAN.md group D4)

Date 2026-12-13. Tag runDnet. Ports 12550-12599. User approval (2026-12-13): the .NET SDK image
`mcr.microsoft.com/dotnet/sdk:8.0` may be pulled from the official Microsoft registry (mcr.microsoft.com)
to build these cases; with that allowed, D4 becomes class A.

Class A: the shipped models and jar are used unchanged, fitted only in deployment values.
- Steeltoe (presented token): shipped presented-token requirements R1-R6 and the shared RS jar
  `../tool/msc-logger-2-rs.jar` (SHA-256 ee290aac6c4f1136…), as kube2.
- Sustainsys (SAML login): the shipped SAML SSO model
  `frontend/msc-logger-2/config/reference-saml-sso.json` (S1,S20-S32) and the shipped jar
  `frontend/msc-logger-2/msc-logger-2.jar` (SHA-256 e81bdc65b3e743f1…), as runA34/saml-jvm. Only
  deployment values set: S1 ACS URL, S20 issuer map, trustedSigners fingerprints.

Detection criterion (CRITERION-DECISION.md): advisory DETECTED if the party-side requirement is violated
5/5 on the affected-release attack and 0/5 on the fixed-release attack, with conforming runs clean.
5 attack + 5 conforming per release (20 runs per case). Verdict taken only from each run's raw
`runs/<cell>/checker-report.json`.

Build toolchain: official .NET 8 SDK image only. NuGet packages from nuget.org (official registry).
Throwaway RSA keys / self-signed certs generated at run time, kept OUTSIDE the repo (scratchpad). No
raw token, assertion, private key, certificate or /Users path is written under this folder (scanned: all 0).

## Results (from raw checker-report.json; separator = party requirement)

| Case | GHSA / CVE | Product | affected → fixed | Attack | Separator | aff-atk | fix-atk | conforming | Status |
|---|---|---|---|---|---|---|---|---|---|
| steeltoe | GHSA-7fqc-p256-7pwj / CVE-2026-50202 | Steeltoe.Security.Authentication.JwtBearer | 4.1.0 → 4.2.0 | cross-scheme `kid`-cache confusion (two JwtBearer schemes, shared kid; prime scheme A, forge for scheme B) | R6 | 5/5 | 0/5 | clean | DETECTED |
| case1 | GHSA-9475-xg6m-j7pw / CVE-2020-5268 | Sustainsys.Saml2 | 2.6.0 → 2.7.0 | assertion with non-bearer (holder-of-key) SubjectConfirmation Method, validly signed (**) | S30 | 5/5 | 0/5 | clean | DETECTED |
| case2 | GHSA-fv2h-753j-9g39 / CVE-2023-41890 | Sustainsys.Saml2 | 2.9.1 → 2.9.2 | Response from a second trusted IdP (Issuer=idp2) accepted for an idp1-initiated request (**) | S21 | 5/5 | 0/5 | clean | DETECTED |

Message constraints (violated in both attack cells by construction, the attacker did send that message):
R5 (signature) for steeltoe; S29 (bearer method) for case1; S20 (issuer matches requested IdP) for case2.
The fixed-release attack rejects the request before serving (401 steeltoe; HTTP 500 at the ACS for the two
Sustainsys SPs), so the party requirement (R6/S30/S21) is not violated there.

Version pairs are the advisory's own ranges: last affected vs first_patched_version. All three have a fix
(none NO-FIX). For case2 the advisory also lists Kentor.AuthServices <=0.23.0 with no fix; the run uses the
Sustainsys.Saml2 2.x line, which has a fixed release (2.9.2).

(**) Reconstruction: the malicious SAML Response is minted by a throwaway trusted IdP (a self-signed signer
registered in the SP and in trustedSigners) because no real IdP issues a holder-of-key assertion (case1) or a
second-issuer response (case2) on demand. The SP and the attack condition are the advisory's; the signer is a
local stand-in. The Steeltoe case reproduces the documented mechanism literally (real Steeltoe TokenKeyResolver,
real JWKS fetch) and is not marked.
