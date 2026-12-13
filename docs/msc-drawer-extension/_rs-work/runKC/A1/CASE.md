# A1: Keycloak as SAML SP (broker), old releases — NO deployable official image

Both A1 advisories concern Keycloak as a SAML service provider (broker) on old releases.

| # | GHSA | CVE | affected / fixed (from the advisory) | planned image pair |
|---|---|---|---|---|
| 1 | GHSA-gf2j-7qwg-4f5x | CVE-2018-14637 | `keycloak-core` < 4.6.0 / **4.6.0** | 4.5.0.Final / 4.6.0.Final |
| 2 | GHSA-4fgq-gq9g-3rw7 | CVE-2019-10201 | `keycloak-core` <= 6.0.1 / **7.0.0** | 6.0.1 / 7.0.0 |

Patched versions confirmed from each advisory's `first_patched_version` (4.6.0; 7.0.0).

## Verdict: NOT-VERIFIABLE (no official, pullable image)

The BRIEF allows only official public registry images (`quay.io/keycloak/keycloak` or the Docker Hub `jboss/keycloak`
tags the plan names). Neither pair can be deployed:

- **Docker Hub `jboss/keycloak` is gone.** `GET https://hub.docker.com/v2/repositories/jboss/keycloak/` returns
  `{"message":"object not found"}`; every tag lookup (4.5.0.Final, 4.6.0.Final, 6.0.1, 7.0.0) is HTTP 404. The old
  WildFly-based Keycloak images that used to live there are no longer published.
- **`quay.io/keycloak/keycloak` has no 4.x line.** The tag list contains no 4.5.x / 4.6.x (filtering `like:4.5` /
  `like:4.6` returns only `26.4.x`), so GHSA-gf2j cannot be run at all.
- **`quay.io/keycloak/keycloak:6.0.1` and `:7.0.0` are listed but not pullable.** They are Docker image manifest
  **schema 1**, whose support current Docker has removed:
  `docker pull` exits 1 with "Docker Image Format v1 and Docker Image manifest version 2, schema 1 support has been
  removed ... Suggest the author ... to upgrade the image". So GHSA-4fgq cannot be deployed with the current engine.

No image outside the allowed official registries was tried (per the BRIEF). Both cases are therefore left
NOT-VERIFIABLE with the cause above; nothing was deployed for A1.
