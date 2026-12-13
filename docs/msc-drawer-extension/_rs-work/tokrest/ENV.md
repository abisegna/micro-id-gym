# tokrest environment (recorded 2026-12-13)

Pinned Checker jar (as runA1112): /private/tmp/claude-501/s/326614501222/scratchpad/runA1112/msc-logger-2-PINNED.jar
  jar_commit  = 74edc8e0 (frontend/msc-logger-2/msc-logger-2.jar)
  jar_sha256  = e81bdc65b3e743f15b39eefddfe964a72eca7e4a562f3242a1503ae59f4e995c
Shipped presented-token model: frontend/msc-logger-2/config/reference-token-presentation.json (R1-R10b, R6 discriminator).
No shipped model / Logger / Checker / jar modified. No containers, images or realms created by this pass.

## Hard blockers verified this pass (why no run was performed)
- Free disk on /System/Volumes/Data = 14 GiB and falling under other agents; headroom to the 12 GiB
  hard stop = ~2 GiB. The brief's rule: stop below 12 GiB. Pulling/building any of the product
  deployments below (zitadel+postgres, obot Go build, UAA war+Tomcat) would cross 12 GiB and crash
  the shared Docker daemon (the failure the disk rule exists to prevent).
- Shared Docker already runs another agent's zitadel deployment (msc-a9rest-zit-aff / msc-a9rest-zit-pg)
  plus msc-bc-* and msc-heavy2-openam; must not be touched.
- node is broken on this host: 'node -v' -> Abort trap: 6. JupyterHub cannot start its
  configurable-http-proxy, so the LTI launch POST cannot be driven over HTTP.
- No runnable cloudfoundry/uaa image exists at the 2018-era 4.19.x versions (Docker Hub lists only
  attestation blobs); the only path is a Gradle war build, which exceeds the disk headroom.
