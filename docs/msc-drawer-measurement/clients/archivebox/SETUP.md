# ArchiveBox 0.9.77 (selection 9) — proposed exclusion

**EXCLUDE? E4** (inclusion criterion 3 not met: no OIDC/OAuth Client). ArchiveBox 0.9.77 has no OpenID Connect or
OAuth 2.0 login. Its authentication documentation at the tag lists username/password, reverse-proxy headers and LDAP,
and says under "Not Yet Supported: SAML / OAuth2 / OpenID Authentication" that these are not natively supported and must
be bridged through an external IdP/proxy (https://github.com/ArchiveBox/ArchiveBox/blob/v0.9.77/docs/Setting-up-Authentication.md#L101-L114;
also https://docs.archivebox.io/). The source at the tag (commit 289d6a5904642b02c618e77f225aa28bd201a145) has no
OIDC/OAuth client library (no allauth, mozilla-django-oidc, social-auth or authlib in pyproject.toml or the Python code).

## Image

- `docker.io/archivebox/archivebox@sha256:f63170551ec48d7aa087c71e2d093156dbf4b4ed8680e2f97f22483e3bc71e55` (tag `0.9.77`).
  Not configured: nothing connects it to an IdP.

## Endpoint List (filled after the trial login)

Not applicable.
