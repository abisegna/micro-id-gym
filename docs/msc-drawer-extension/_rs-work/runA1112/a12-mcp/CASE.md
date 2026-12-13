# A12 / MCP TypeScript SDK GHSA-rvq5-wwqv-78pq (CVE-2026-111771)

- Product: @modelcontextprotocol/express (MCP resource server bearer auth), delegating to
  @modelcontextprotocol/server (the check location).
- Versions run: affected express 2.0.1 + server 2.2.0; fixed express 2.0.2 + server 2.3.0 (npm).
  Advisory fixes: express 2.0.2, server 2.3.0 (also sdk 1.32.0, server-legacy 2.3.1). npm resolves
  express 2.0.1's server dep to a FIXED 2.5.0, so server is pinned to an affected 2.2.0; source
  confirms `expectedResource`/`sameResource` absent in server 2.2.0 and express 2.0.1 does not forward
  expectedResource, both present in 2.3.0 / express 2.0.2.
- Check: the app passes expectedResource (its RFC 8707 resource id) to requireBearerAuth; the affected
  release drops/ignores it (no audience check) so a token minted for another resource is accepted.
  Message constraint R1 (aud; RFC 8707 S2 / RFC 9068 S4). Discriminator R6.
- Reconstruction (from advisory text, NOT a published PoC): verifier checks JWT signature + exp only
  and reports resource=aud; conforming aud = this RS resource, attack aud = http://other.example/mcp.
  Node runs via nvm v22.20.0 (host homebrew node is broken: missing libicui18n.74.dylib).
- Model model.json: presentation.to=RS, path /mcp; R1 aud, R6. Discriminator R6.
- Verdict (raw checker-report.json, R6): affected-attack R6 fail 5/5 (HTTP 200); fixed-attack 0/5
  (HTTP 401); conforming 0/5 both (HTTP 200). R1 violated in both attack cells by construction.
- Status: DETECTED.
- Run: venv/bin/python a12-mcp/driver.py (node_modules under scratchpad/runA1112/mcp-aff, mcp-fix)
