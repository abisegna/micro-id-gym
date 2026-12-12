# Does the profile cover ten years of Client/IdP protocol vulnerabilities?

Question: taking the Identity Management protocol vulnerabilities of Clients and IdPs published in the last ten
years (2016-2026) that pass our selection criteria, does MSC Drawer's profile report each one, and what, if anything,
must be added to the profile?

This is a **design analysis from the advisory text and the existing requirements**, written before the new cases are
reproduced. It says which requirement would report each case and whether that requirement is already in the frozen
profile (commit `1801266a`). It does **not** assert detection: a case counts as detected only after its affected and
fixed releases are reproduced and checked, which is tracked separately in `docs/msc-drawer-extension/`.

## Population

- 2025-2026: 231 screened advisories, 29 included + 5 development cases + SPID/CIE = 36 reproduced (`CANDIDATES.md`,
  `SCREENING.md`, Table 5 of the paper).
- 2017-2024: 66 screened advisories, 21 included or to be attempted (`EXTENSION-2017-2024.md`).
- 2016 and earlier in the window: no reviewed advisory in the eight ecosystems matches the field and protocol terms.

Ten-year total if all reproduce: up to 57. Some 2017-2024 cases are "include if runnable": a Client bound to one
public IdP (GitHub, GitLab, Bitbucket) or a dead runtime (Ruby 1.8, PHP 5) may not run locally; those scale out and
are reported as not runnable, not as missed.

## Which requirement reports each added case

Requirement families already in the frozen profile (only deployment fitting needed: endpoints, redirect URIs,
trusted signers, field locations):

| Requirement (standard) | Added cases it reports |
|---|---|
| C7 / C23 OIDC, mismatching or absent `state`, no token use after (RFC 6749 10.12) | next-auth CVE-2023-27490; @fastify/oauth2 CVE-2023-31999; Jenkins Bitbucket OAuth, GitLab, GitHub OAuth; omniauth-oauth2 CVE-2012-6134 |
| C22 / C23 SAML, one Assertion with a trusted signature, no access otherwise (SAML Core 5) | passport-wsfed-saml2 CVE-2017-16897 and GHSA-5wrg-8fxp-cx9r; SimpleSAMLphp CVE-2016-9955 |
| C8 SAML, Assertion audience restricted to this SP (SAML Core 2.5.1.4) | Fleet CVE-2022-23600 |
| I1, response only to a registered redirection URI, exact match (RFC 6749 3.1.2.2) | Spring Security OAuth CVE-2019-3778 and CVE-2019-11269; doorkeeper-openid_connect CVE-2019-9837; ory/fosite CVE-2020-15234; Keycloak CVE-2023-6134 |
| I6-I9 PKCE, verifier present and matching, no downgrade (RFC 7636) | authentik CVE-2024-23647; yii2-authclient CVE-2023-50714 |

Case needing one addition to the profile (not in the frozen base model):

| Needed requirement | Standard | Added cases |
|---|---|---|
| ID Token `aud` equals the Client's `client_id`; no access otherwise | OIDC Core 3.1.3.7 (2) | Jenkins oic-auth CVE-2024-47806; Micronaut CVE-2023-36820 |
| ID Token `iss` equals the expected Issuer; no access otherwise | OIDC Core 3.1.3.7 (1,3) | Jenkins oic-auth CVE-2024-47807 |

## Does it hold?

It holds, with one principled extension. Every added case is reported by a requirement that the standards prescribe,
and all but three are reported by a requirement family the frozen profile already contains. The three exceptions
(Jenkins oic-auth `aud` and `iss`, Micronaut `aud`) are checks on the claims of the ID Token: OIDC Core 3.1.3.7
requires exactly these, and the paper already names an **extended model** that adds the ID Token claim checks. Adding
`aud` and `iss` constraints to that model is a standard requirement, not a check fitted to these cases.

This does not change the honest limit of the coverage result: the requirements were written from the standards, but
many were written after reading the 2025-2026 advisories. The 2017-2024 cases, published before the profile was
frozen, are the harder test of generalization; their reproduction is pending.

## Proposed constraints for the extended model (to be validated by runs)

C28, C29 on the OIDC Client model, of the same `oneOf` / `absentIfViolated` shape as C20/C21:

```
{ "id": "C28", "type": "equal", "field": "IDToken.aud", "other": "T1.client_id",
  "description": "the ID Token is issued for this Client (OIDC Core 3.1.3.7)" }
{ "id": "C29", "type": "absentIfViolated", "transition": "T6", "violated": "C28",
  "description": "no access to the application when the ID Token is for another Client" }
{ "id": "C30", "type": "oneOf", "field": "IDToken.iss", "values": ["<expected issuer>"],
  "description": "the ID Token issuer is the expected IdP (OIDC Core 3.1.3.7)" }
{ "id": "C31", "type": "absentIfViolated", "transition": "T6", "violated": "C30",
  "description": "no access to the application when the ID Token issuer is not the expected one" }
```

These require the Logger to decode the ID Token (already done for the nonce model's C8/C9). They are proposed here and
are not added to any shipped model until the oic-auth and Micronaut cases are reproduced on their releases.
