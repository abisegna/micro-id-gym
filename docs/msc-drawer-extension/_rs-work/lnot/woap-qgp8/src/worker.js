// Minimal Worker exercising @cloudflare/workers-oauth-provider's authorize + token endpoints.
// The default handler auto-approves authorization (no interactive UI) so the flow is deterministic.
// /setup creates one public client (tokenEndpointAuthMethod 'none') with a fixed redirect_uri.
import { OAuthProvider } from "@cloudflare/workers-oauth-provider";

const api = { async fetch(req, env, ctx) { return new Response(JSON.stringify({ ok: true, user: ctx.props }), { headers: { "content-type": "application/json" } }); } };

const defaultHandler = {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (url.pathname === "/setup") {
      const c = await env.OAUTH_PROVIDER.createClient({
        clientId: "msc-public-client",
        redirectUris: ["http://localhost:12919/cb"],
        tokenEndpointAuthMethod: "none",
        grantTypes: ["authorization_code"],
        responseTypes: ["code"],
      });
      return new Response(JSON.stringify({ clientId: c.clientId }), { headers: { "content-type": "application/json" } });
    }
    if (url.pathname === "/authorize") {
      const ar = await env.OAUTH_PROVIDER.parseAuthRequest(req);
      const { redirectTo } = await env.OAUTH_PROVIDER.completeAuthorization({
        request: ar, userId: "alice", metadata: {}, scope: ar.scope || [], props: { userId: "alice" },
      });
      return new Response(null, { status: 302, headers: { Location: redirectTo } });
    }
    return new Response("not found", { status: 404 });
  },
};

export default new OAuthProvider({
  apiRoute: "/api/",
  apiHandler: api,
  defaultHandler,
  authorizeEndpoint: "/authorize",
  tokenEndpoint: "/token",
  accessTokenTTL: 3600,
  scopesSupported: ["read"],
});
