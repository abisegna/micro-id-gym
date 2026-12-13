# B1 (third product), ZITADEL token exchange privilege escalation (GHSA-vrh8-c9cm-wh8v, CVE-2026-56668)

Decision requested (R1 vs R10b): **R1 (aud)**. The advisory's fix is "enforcing strict audience ownership
verification" and restricting the exchanged scopes to a subset of the original token's. The discriminating
requirement is therefore R1: in a token exchange the aud of the presented subject_token must identify a resource the
exchanging client owns (deployment value R1.values = the audiences the client owns). R10b (azp/client_id, "the token
belongs to the client initiating the exchange") is the secondary reading and is weaker here (RFC 8693 states no MUST
for the client binding); R1 maps directly to the advisory's "audience ownership".

Verdict: **NOT RUN (deployment deferred)**. The image (ghcr.io/zitadel/zitadel:v4.15.2, 170 MB) is small, but a
faithful run needs: a Postgres database and ZITADEL init; the token-exchange instance feature enabled through the
management API (off by default); two projects/apps (a low-privilege one and a higher-privilege target) with role
grants; and a subject_token obtained without ROPC (ZITADEL does not enable the password grant), i.e. a machine user
with a key/PAT. That is a large scripted API setup with the same low reproduction odds seen for the Keycloak
token-exchange case B6, so it was not completed here. No model change is needed (R1 is shipped); only deployment
values would be set when the run is done. The decision above stands for whoever runs it.
