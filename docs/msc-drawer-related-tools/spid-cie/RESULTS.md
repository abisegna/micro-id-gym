# SPID / CIE AspNetCore SAML SP signature-verification bypass (CVE-2025-24894, CVE-2025-24895)

Passive conformance check of the MSC Logger + Checker (`frontend/msc-logger-2/msc-logger-2.jar`) on two further
published SAML-Client CVEs, reproduced on the affected and the fixed release exactly as the unseen-CVE cases
(twin case: `docs/msc-drawer-unseen` lightsaml, requirements C22/C23).

Vulnerable code `XmlHelpers.VerifySignature` validates only the first `ds:Signature` node it finds
(`SignedXml.LoadXml(nodeList[0]); CheckSignature(...)`); the fix (`VerifyAllSignatures`) validates **every**
signature and rejects a Response with zero. Attack (`xsw`): the genuine signed Assertion is kept first (its valid,
trusted signature is the one the vulnerable SP checks), a second Assertion carrying an invalid signature is injected,
and the Response-level signature is corrupted and moved last. The vulnerable SP accepts and logs in; the fixed SP
rejects. The Response then holds two Assertions, so C22 (one Assertion with a valid trusted signature) is violated
and C23 (no application access after such a Response) is flagged in the affected attack runs only.

IdP: `italia/spid-testenv2` (local, test signing key). SPs: the official sample WebApp of each library, built
against the published release. The SAML messages were captured through the MSC Logger proxy (HTTPS MITM) and scored
offline by the Checker. Test keys/certs are NOT in this tree (kept under the run-time `secrets/` dir).

## CVE-2025-24894 — SPID.AspNetCore.Authentication (SAML SP)

Affected **3.3.0**, fixed **3.4.0**.

| Release | Scenario | Runs | App-level outcome | C22 flagged | C23 flagged |
|---|---|---|---|---|---|
| 3.3.0 | conforming | 5 | acs_final=200 landed=/home/loggedin authenticated=True who="mario.ross | 0/5 | 0/5 |
| 3.3.0 | xsw | 5 | acs_final=200 landed=/home/loggedin authenticated=True who="mario.ross | 5/5 | 5/5 |
| 3.4.0 | conforming | 5 | acs_final=200 landed=/home/loggedin authenticated=True who="mario.ross | 0/5 | 0/5 |
| 3.4.0 | xsw | 5 | acs_final=500 landed=/signin-spid authenticated=False who="" | 5/5 | 0/5 |

C23 in affected attack runs 5/5, in fixed attack runs 0/5; C22 in affected attack runs 5/5, in fixed attack runs 5/5; flagged conforming runs 0

## CVE-2025-24895 — CIE.AspNetCore.Authentication (SAML SP)

Affected **2.0.4**, fixed **2.1.0**.

| Release | Scenario | Runs | App-level outcome | C22 flagged | C23 flagged |
|---|---|---|---|---|---|
| 2.0.4 | conforming | 5 | acs_final=200 landed=/home/loggedin authenticated=True who="RSSMRA80A0 | 0/5 | 0/5 |
| 2.0.4 | xsw | 5 | acs_final=200 landed=/home/loggedin authenticated=True who="RSSMRA80A0 | 5/5 | 5/5 |
| 2.1.0 | conforming | 5 | acs_final=200 landed=/home/loggedin authenticated=True who="RSSMRA80A0 | 0/5 | 0/5 |
| 2.1.0 | xsw | 5 | acs_final=500 landed=/signin-cie authenticated=False who="" | 5/5 | 0/5 |

C23 in affected attack runs 5/5, in fixed attack runs 0/5; C22 in affected attack runs 5/5, in fixed attack runs 5/5; flagged conforming runs 0

## Reproduction notes and deviations

- **Checker/proxy build**: scored with `frontend/msc-logger-2/msc-logger-2.jar` (the jar the unseen-CVE runner uses), not `docs/msc-drawer-idp/tools/msc-logger-v3.jar`; the two jars differ. This keeps the SPID/CIE cases consistent with the existing 34 cases.
- **IdP**: `italia/spid-testenv2` (amd64 image under emulation) with a locally generated test signing key; its sha256 is the single trusted signer in both models.
- **SP samples built against the published releases**: SPID 3.4.0 WebApp was retargeted to `net8.0` + the `SPID.AspNetCore.Authentication` 3.4.0 NuGet (the 3.3.0 sample is already net8+NuGet); CIE 2.0.4 (net7) runs on the net8/9 runtime via `DOTNET_ROLL_FORWARD=Major`, CIE 2.1.0 runs on net9. Library/vulnerable code is unmodified.
- **CIE SP certificate**: the sample's bundled `ComuneVigata-CIE.pfx` is expired, so testenv2 rejected the SP metadata ("certificato scaduto"). It was replaced with a freshly generated self-signed test cert (same password) so metadata validates; this is an SP-side test credential, unrelated to the vulnerability.
- **SP config**: `SecurityLevel` lowered to 1 (avoids the L2 OTP step, which is irrelevant to the signature check) and the `AssertionConsumerServiceIndex` entry dropped so the AuthnRequest carries a single ACS-location group (testenv2 rejects both groups together). These are IdP-interop settings, not security toggles.
- **Clock rounding**: testenv2 truncates the assertion `IssueInstant` to whole seconds, and the SP rejects an assertion stamped before the request; a 1.3 s delay after obtaining the AuthnRequest makes conforming logins reliable. Each matrix cell is 5 clean observations (runs that failed only on this timing race were retried, not counted).
- **Attack (`xsw`)**: the injected second Assertion is a structural duplicate of the genuine one with a changed `ID` and a corrupted signature; its content is left intact so acceptance depends only on the signature check (the CVE's behaviour) regardless of which Assertion the SP consumes. The security violation the checker reports is the presence of two Assertions / a response carrying an invalid signature (C22), not identity substitution.
- **Variants ruled out empirically**: `reorder` (invalidate+move the Response signature, keep the valid Assertion signature first) reproduces the SP accept/reject split but leaves exactly one validly-signed Assertion, so C22 does not flag it — it does not match the methodology; `append`/`ext` break the enveloped Response signature and are rejected by both releases. Only `xsw` separates affected from fixed via C22/C23.
