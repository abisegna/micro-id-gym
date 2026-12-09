// @auth/qwik usage ("src/routes/plugin@auth.ts") with the custom OIDC provider of the Auth.js guide
// "Configuring OAuth providers > Use your own provider". clientId, clientSecret and issuer are read by @auth/qwik
// from AUTH_MSC_ID, AUTH_MSC_SECRET, AUTH_MSC_ISSUER (setEnvDefaults); AUTH_SECRET and AUTH_TRUST_HOST likewise.
import { QwikAuth$ } from "@auth/qwik"

export const { onRequest, useSession, useSignIn, useSignOut } = QwikAuth$(() => ({
  providers: [{ id: "msc", name: "MSC", type: "oidc" }],
}))
