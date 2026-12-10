# PORTA on the five cases, from its code (not run)

Decision of the authors (2026-12-10): PORTA is not run; it needs a paid OpenAI key to generate sequences for a new
target or version, and the code shows it cannot produce the condition of the one case in its scope. Everything below
was read from the published sources; nothing was executed.

Sources read:

- PORTA, https://github.com/dlgroupuoft/PORTA at commit `c42677e6a1be77ad704ee5ef62fd614f85ec8666` (the only commit,
  2026-09-17): `fuzzer/src/utils/saml_factory.py`, `fuzzer/src/stateful/sequence_executor.py`.
- authentik, `authentik/sources/saml/processors/response.py` at tags `version/2026.8.1` (affected) and
  `version/2026.8.2` (fixed) of https://github.com/goauthentik/authentik.
- The PORTA paper (CCS 2026), Section 3, threat model: client-side attacks (XSS, CSRF, clickjacking) are out of scope.

## The four library Clients (fastapi-sso, better-auth, Authlib, python-social-auth)

Out of scope by design: PORTA targets identity brokers configured through their admin APIs, without a browser
(paper, Sections 3-4; Table 2 lists Vault, Keycloak, Dex, Casdoor, Authentik, Zitadel, Logto). The four
vulnerabilities are login CSRF or session binding flaws of a Client, the class that its threat model excludes.

## authentik CVE-2026-94612 (SAML source, allow_idp_initiated)

The fix (2026.8.2) adds `_verify_destination()` (line 249) and `_verify_subject_confirmation()` (line 263, the
`SubjectConfirmationData` `Recipient` must be this Source's ACS) and `_verify_not_seen_before()` (line 301). Neither
release checks the `Audience`: the word does not occur in either file; `_verify_conditions()` (2026.8.1, lines
133-146) checks only `NotBefore` and `NotOnOrAfter`.

PORTA builds every SAML response for the target with `Destination` and `Recipient` equal to the ACS of the target:

- `sequence_executor.py`, `_build_saml_via_factory` (from line 3825): `sp_acs_url` is the target's ACS and is passed
  as `destination` to the factory (lines 3889, 3898); the hand-built variants write `Destination="{sp_acs_url}"` and
  `Recipient="{sp_acs_url}"` (lines 3635/3643 and 3768/3776).
- `saml_factory.py`, `_build_assertion` (from line 324): `Recipient` is set to `destination` (line 358).
- The only addressing mutation is the `Audience` override (`_wrong_audience`, `sequence_executor.py` lines 3860 and
  3926-3934).

Hence: PORTA never produces an assertion whose `Destination` or `Recipient` names another SP, which is the condition
that 2026.8.2 rejects and 2026.8.1 accepts. Its wrong-`Audience` assertions are accepted or rejected alike by both
releases, which check no `Audience`, so they do not separate the affected from the fixed release. A new mutation
(wrong `Recipient`/`Destination`) would be needed; it is not in the published code.

| Case | PORTA |
|---|---|
| fastapi-sso, better-auth, Authlib, python-social-auth | out of scope (library Clients; client-side attacks excluded) |
| authentik | in scope (broker), but no operation produces the condition of the CVE; not detected by construction |
