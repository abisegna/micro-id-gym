# GHSA-c2jp-c369-7pvx — fastmcp OAuthProxy confused-deputy (2.x line)

Group nr6/g4. Jar (shipped HEAD) SHA-256: `1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d`. No model/Logger/jar modified; no run performed.

## Case
fastmcp < 2.13.0 / fixed 2.13.0 (PyPI). Advisory (api.github.com): the FastMCP server acts as OAuth **Client**
to a downstream AS (e.g. Entra ID) and as **AS** to the MCP client. After a victim has consented to the
server's static downstream client, the downstream IdP stops prompting; an attacker coerces the victim onto the
attacker's `/authorize` URL and the proxy links the attacker's DCR-registered client to the authenticated
session and returns the code to the attacker's redirect_uri. Same class of defect (missing consent/browser
binding on the proxy callback) as GHSA-rww4-4w9c-7733, on the 2.x line; the two are the same flaw
(borderline55/ANALYSIS.md I7).

## Why NOT-VERIFIABLE (no reference requirement for the violated check)
Identical reasoning to GHSA-rww4-4w9c-7733: the attacker's message reaches the proxy callback over HTTP, but
the violated check is browser/consent binding beyond the OAuth `state`. The `state` is valid in the attack,
so the shipped state-binding requirements C22/C23 do not separate the affected (< 2.13.0) from the fixed
(2.13.0) release, and no shipped reference requirement models the consent cookie the fix adds. The proxy is a
two-role party (Client + AS) the single-role reference models do not describe. Adding a requirement is
disallowed. **NOT-VERIFIABLE.**
