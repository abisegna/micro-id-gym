import http from "node:http";
import { betterAuth } from "better-auth";
import { genericOAuth } from "better-auth/plugins";
import { memoryAdapter } from "better-auth/adapters/memory";
import { toNodeHandler } from "better-auth/node";

// The application of the third configuration (../../../msc-drawer-known-cves/better-auth/app-fixed/app.mjs),
// pointed at the conformance suite's discovery document instead of fixed Keycloak endpoints (see README.md).
const DISCOVERY = process.env.OIDC_DISCOVERY;
const auth = betterAuth({
  baseURL: "http://localhost:5050",
  basePath: "/api/auth",
  secret: process.env.SECRET || process.env.MSC_TEST_SECRET,   // test value from the environment (docs/msc_test_env.py)
  database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
  account: { storeStateStrategy: "cookie" },
  emailAndPassword: { enabled: false },
  advanced: { useSecureCookies: false },
  plugins: [genericOAuth({ config: [{
    providerId: "kc",
    discoveryUrl: DISCOVERY,
    authentication: "basic",   // the plan requires client_secret_basic; the plugin's default is client_secret_post
    clientId: process.env.CLIENT_ID || "msc-rp",
    clientSecret: process.env.CLIENT_SECRET || process.env.MSC_TEST_SECRET,
    scopes: ["openid", "profile", "email"],
    pkce: false,
  }] })],
});

const handler = toNodeHandler(auth);
const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, "http://localhost:5050");
  if (u.pathname === "/login") {
    try {
      const r = await fetch("http://127.0.0.1:5050/api/auth/sign-in/oauth2", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ providerId: "kc", callbackURL: "/" }),
      });
      const body = await r.json();
      const sc = typeof r.headers.getSetCookie === "function" ? r.headers.getSetCookie() : [];
      for (const c of sc) res.appendHeader("set-cookie", c);
      if (body && body.url) { res.writeHead(302, { Location: body.url }); res.end(); return; }
      res.writeHead(500); res.end("no url: " + JSON.stringify(body)); return;
    } catch (e) { res.writeHead(500); res.end("login error: " + e.message); return; }
  }
  if (u.pathname === "/") {           // where the login lands: says whether a session exists
    const h = new Headers();
    for (const [k, v] of Object.entries(req.headers)) if (typeof v === "string") h.set(k, v);
    let s = null;
    try { s = await auth.api.getSession({ headers: h }); } catch (e) { s = null; }
    res.writeHead(200, { "content-type": "text/plain" });
    res.end(s && s.user ? "Login completed (session for " + (s.user.email || s.user.id) + ")" : "No session");
    return;
  }
  return handler(req, res);
});
server.listen(5050, "0.0.0.0", () => console.log("better-auth app on 5050"));
