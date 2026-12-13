# GHSA-rww4-4w9c-7733 (CVE-2026-27124) — fastmcp OAuthProxy consent binding

Group nr6/g4. Jar (shipped HEAD) SHA-256: `1a3175d7ea831c185dbbad0ed28d021539d86fe007b111423d5d6d24fe2cc63d`. No model/Logger/jar modified; no run performed.

## Case
fastmcp < 3.2.0 / fixed 3.2.0 (PyPI). Advisory (api.github.com): the FastMCP OAuthProxy
`_handle_idp_callback` does **not verify that the browser delivering the callback is the one that gave
consent**. In combination with an upstream IdP that skips the consent page for previously authorized clients,
an attacker lures a consented victim onto the attacker's authorization URL; the proxy accepts the callback
because the `state`/`code` pair is **valid**, and issues a code to the attacker's client (confused deputy).

## Why NOT-VERIFIABLE (no reference requirement for the violated check)
- Does the attacker's message reach a party in HTTP? Yes — the victim's browser delivers a valid
  `(state, code)` to the OAuthProxy callback; it is on the wire and recordable.
- Does a published reference model cover the violated check? No. The violated check is "the callback is bound
  to the browser that gave consent" via a browser-bound consent value (the fix in 3.2.0 adds a consent cookie
  / browser-bound state). The shipped browser-binding requirements C22/C23
  (`reference-oidc-code-confidential*.json`) bind the callback to the flow through the OAuth **`state`**.
  In this attack `state` is **valid** (the attacker's own, legitimately issued, flow state), so C22/C23
  cannot separate the affected release from the fixed one: both produce a callback carrying a valid state. No
  shipped requirement models the consent cookie / browser-bound consent value that the fix introduces.
- Additional obstacle: the OAuthProxy is simultaneously **Client** (to the upstream IdP) and **AS** (to the
  MCP client); the reference models each describe a single role.

Per the brief (use the shipped models; if there is no reference requirement for the violated check, write
NOT-VERIFIABLE and do not add a model requirement): **NOT-VERIFIABLE** — the violated check (browser/consent
binding beyond the OAuth `state`) has no shipped reference requirement, and `state` is valid in both
releases so the existing state-binding requirements (C22/C23) do not separate them.
