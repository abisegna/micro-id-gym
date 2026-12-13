// Minimal authorization server for the better-auth case: better-auth with the legacy oidcProvider plugin, in-memory
// storage, one confidential client (type "web") given by the environment. No secret is in this file.
import http from "node:http";
import { betterAuth } from "better-auth";
import { oidcProvider } from "better-auth/plugins";
import { memoryAdapter } from "better-auth/adapters/memory";
import { toNodeHandler } from "better-auth/node";

const base = process.env.BASE_URL;
const db = { user: [], session: [], account: [], verification: [], oauthApplication: [], oauthAccessToken: [], oauthConsent: [] };
export const auth = betterAuth({
  baseURL: base,
  secret: process.env.AUTH_SECRET,
  trustedOrigins: [base],
  database: memoryAdapter(db),
  emailAndPassword: { enabled: true },
  plugins: [
    oidcProvider({
      loginPage: "/sign-in",
      trustedClients: [{
        clientId: process.env.CLIENT_ID, clientSecret: process.env.CLIENT_SECRET, name: "msc-backlog-client", type: "web",
        redirectUrls: [process.env.REDIRECT_URI], disabled: false, skipConsent: true, metadata: null,
      }],
    }),
  ],
});
const handler = toNodeHandler(auth);
http.createServer((req, res) => {
  if (req.url.startsWith("/api/auth")) return handler(req, res);
  res.writeHead(req.url.startsWith("/sign-in") ? 200 : 404, { "content-type": "text/plain" });
  res.end(req.url.startsWith("/sign-in") ? "sign in" : "not found");
}).listen(3000, "0.0.0.0", () => console.log("listening"));
