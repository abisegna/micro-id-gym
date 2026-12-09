// @auth/sveltekit README ("src/auth.ts") with the custom OIDC provider of the Auth.js guide
// "Configuring OAuth providers > Use your own provider". trustHost: true as required outside Vercel in Docker
// (Auth.js "Deployment > Docker"); in a production build @auth/sveltekit sets trustHost ??= dev (false) before
// reading AUTH_TRUST_HOST, so the option is set here.
import { SvelteKitAuth } from "@auth/sveltekit"

export const { handle, signIn, signOut } = SvelteKitAuth({
  providers: [{
    id: "msc",
    name: "MSC",
    type: "oidc",
    issuer: process.env.OIDC_ISSUER,
    clientId: process.env.AUTH_CLIENT_ID,
    clientSecret: process.env.AUTH_CLIENT_SECRET,
  }],
  trustHost: true,
})
