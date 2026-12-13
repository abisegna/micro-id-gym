# nr6 g2 — summary (tag nr6g2)

Jar: `git show HEAD:frontend/msc-logger-2/msc-logger-2.jar` (HEAD 9ae472f5, branch msc-logger-2),
SHA-256 `1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d`. No model/Logger edited.
No case produced attack/conforming runs; none was runnable. Nothing left running.

| GHSA | Product | Release pair | Verdict | Reason (evidence) |
|---|---|---|---|---|
| GHSA-v9xq-2mvm-x8xc (CVE-2024-49755) | Duende.IdentityServer | 7.0.0 -> 7.0.8 | EXCLUDED-LICENCE | NuGet nuspec `requireLicenseAcceptance=true`, bundled LICENSE points to commercial terms at duendesoftware.com/license (both releases). Not open source. |
| GHSA-xwmw-prc4-v3cr | github.com/obot-platform/obot | v0.22.1 -> v0.23.0 | NOT-VERIFIABLE | Wrong-`aud` token is minted by Obot's own flow signed with Obot's own key; reproduction needs the request-side DCR+consent-bypass chain, outside the passive presented-token scope. |
| GHSA-rcm4-jv5g-wccm | zfr/zfr-oauth2-server-module | <0.1.2 -> 0.1.2 | NOT-VERIFIABLE | Class C: needs a `presented_token.active` requirement absent from the shipped model; opaque token carries no claim on the wire; model edits forbidden. |
