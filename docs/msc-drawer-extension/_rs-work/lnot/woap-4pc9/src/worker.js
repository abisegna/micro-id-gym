// Worker for the redirect_uri-validation case (GHSA-4pc9-x2fx-p7vj / CVE-2025-4143).
// /setup creates one public client with a single registered redirect_uri.
// /authorize auto-approves (models an app that auto-re-authorizes a known client, the advisory's precondition).
// parseAuthRequest validates redirect_uri on 0.0.5 (throws) but not on 0.0.4; the error is turned into a 400.
import { OAuthProvider } from "@cloudflare/workers-oauth-provider";
const api = { async fetch(req, env, ctx) { return new Response("ok"); } };
const defaultHandler = {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    if (url.pathname === "/setup") {
      const c = await env.OAUTH_PROVIDER.createClient({
        redirectUris: ["http://localhost:12919/cb"], tokenEndpointAuthMethod: "none",
        grantTypes: ["authorization_code"], responseTypes: ["code"],
      });
      return new Response(JSON.stringify({ clientId: c.clientId }), { headers: { "content-type": "application/json" } });
    }
    if (url.pathname === "/authorize") {
      let ar;
      try { ar = await env.OAUTH_PROVIDER.parseAuthRequest(req); }
      catch (e) { return new Response(JSON.stringify({ error: "invalid_request", msg: String(e) }), { status: 400, headers: { "content-type": "application/json" } }); }
      const { redirectTo } = await env.OAUTH_PROVIDER.completeAuthorization({
        request: ar, userId: "alice", metadata: {}, scope: ar.scope || [], props: { userId: "alice" },
      });
      return new Response(null, { status: 302, headers: { Location: redirectTo } });
    }
    return new Response("not found", { status: 404 });
  },
};
export default new OAuthProvider({
  apiRoute: "/api/", apiHandler: api, defaultHandler,
  authorizeEndpoint: "/authorize", tokenEndpoint: "/token", accessTokenTTL: 3600, scopesSupported: ["read"],
});
