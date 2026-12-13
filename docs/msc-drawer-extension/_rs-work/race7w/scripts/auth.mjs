// better-auth authorization server, PostgreSQL (async) adapter, legacy oidcProvider plugin.
// One confidential trusted client from the environment. No secret in this file.
import { betterAuth } from "better-auth";
import { oidcProvider } from "better-auth/plugins";
import { Pool } from "pg";

const base = process.env.BASE_URL;
export const auth = betterAuth({
  baseURL: base,
  secret: process.env.AUTH_SECRET,
  trustedOrigins: [base],
  database: new Pool({ connectionString: process.env.DATABASE_URL }),
  emailAndPassword: { enabled: true },
  plugins: [
    oidcProvider({
      loginPage: "/sign-in",
      trustedClients: [{
        clientId: process.env.CLIENT_ID, clientSecret: process.env.CLIENT_SECRET,
        name: "msc-race7w-client", type: "web",
        redirectUrls: [process.env.REDIRECT_URI], disabled: false, skipConsent: true, metadata: null,
      }],
    }),
  ],
});
