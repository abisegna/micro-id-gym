# GHSA-v9xq-2mvm-x8xc (CVE-2024-49755) — Duende.IdentityServer

Verdict: **EXCLUDED-LICENCE** (not run, no artefact downloaded for execution).

- Package: `Duende.IdentityServer` (NuGet). Affected `>= 7.0.0, < 7.0.8`, fixed `7.0.8`.
  (advisory api.github.com/advisories/GHSA-v9xq-2mvm-x8xc)
- Advisory: local API authentication handler does not validate the DPoP `cnf` claim against the
  proof key, so a leaked DPoP access token is accepted at `LocalApiAuthenticationHandler` endpoints
  without the private key. Token element: `cnf.jkt` vs the DPoP proof public key.

## Licence check (the brief requires it first)

NuGet nuspec of both the affected and the fixed artefact (official registry,
`api.nuget.org/v3-flatcontainer/duende.identityserver/<ver>/duende.identityserver.nuspec`):

- `7.0.8`: `<requireLicenseAcceptance>true</requireLicenseAcceptance>`, `<license type="file">LICENSE</license>`, `<copyright>Duende Software</copyright>`.
- `7.0.0`: identical licence fields.

LICENSE file bundled in the official nupkg `duende.identityserver.7.0.8.nupkg`:

> By accessing the Duende IdentityServer code here, you are agreeing to the following licensing terms:
> https://duendesoftware.com/license
> If you do not agree to these terms, do not access the Duende IdentityServer code.

This is a commercial (source-available) licence, not open source, and `requireLicenseAcceptance=true`.
Per the brief's condition 3 (affected and fixed release must be open source and runnable locally) and
the Duende-specific instruction, the case is EXCLUDED-LICENCE and was **not run**. No workaround tried.

Jar SHA-256 (git show HEAD:frontend/msc-logger-2/msc-logger-2.jar, HEAD 9ae472f5):
`1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d` (not exercised for this case).
