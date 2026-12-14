# GHSA-xwmw-prc4-v3cr: Obot OAuth dynamic client registration enables API token theft via audience confusion

Verdict: **NOT-RUN** (blocked at deployment; the flow cannot be driven locally within modest effort).

Expected separating requirement, had it run: **R1 (aud) with R6** (the token minted with `aud = requested MCP
server` is accepted against the wider Obot API because the API validates `iss` but not `aud`).

## Advisory and release pair (confirmed)

- Advisory (api.github.com/advisories/GHSA-xwmw-prc4-v3cr): three issues combine; the final step is that the
  MCP OAuth token, whose audience is the requested MCP server, is accepted across the victim's wider API
  because "Obot's JWT verification validated the issuer but not the audience". The fix (v0.23.0) adds "audience
  validation as a fail-safe".
- Affected `<= v0.22.1` (`OBOT_SERVER_ENABLE_AUTHENTICATION=true`); first patched **v0.23.0**. Both tags exist
  on `ghcr.io/obot-platform/obot` (manifest 200 for v0.22.1 and v0.23.0).

## Blocker (exact)

The Obot server cannot be started locally within modest, safe effort:

1. **MCP runtime requires the host Docker daemon.** Booting `ghcr.io/obot-platform/obot:v0.23.0` (and v0.22.1)
   exits with code 1 after database migration, logging:
   `failed to initialize Docker backend: ... failed to connect to the docker API at
   unix:///var/run/docker.sock`. The apiserver shuts down and never serves (health check returns no response).
   Supplying the backend means mounting the host's `/var/run/docker.sock` into the container, which hands the
   container control of the host Docker daemon. This was not done (oversight/host-control concern).
2. **The vulnerability further requires an external auth provider and a logged-in victim.** Exploitation
   (per the advisory) needs authentication enabled with an OAuth/OIDC auth provider (real credentials), a
   logged-in user session, OAuth dynamic client registration, a registered MCP server, the auto-completing
   authorization flow, and the token exchange, before the minted token is presented to the Obot API. None of
   this is drivable purely locally on ports 13950-13999 within modest effort.

Both the affected and the fixed releases were confirmed to hit blocker (1) on boot. No run was performed; the
outcome is open (a DETECTED `**` via R1/R6 would be plausible if the flow could be driven). No workaround was
attempted that would mount the host Docker socket.

Leftovers: none. The failed obot containers and the two pulled images were removed.
