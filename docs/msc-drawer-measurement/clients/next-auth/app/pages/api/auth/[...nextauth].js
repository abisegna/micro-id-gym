// Login and callback routes: NextAuth.js v4 API route (README, "pages/api/auth/[...nextauth].js"),
// with a custom OIDC provider shaped as in the v4 docs, "Using a custom provider".
import NextAuth from "next-auth"

export const authOptions = {
  providers: [
    {
      id: "msc",
      name: "MSC",
      type: "oauth",
      wellKnown: `${process.env.OIDC_ISSUER}/.well-known/openid-configuration`,
      authorization: { params: { scope: "openid email profile" } },
      idToken: true,
      checks: ["pkce", "state"],
      clientId: process.env.CLIENT_ID,
      clientSecret: process.env.CLIENT_SECRET,
      profile(profile) {
        return {
          id: profile.sub,
          name: profile.name,
          email: profile.email,
          image: profile.picture,
        }
      },
    },
  ],
}

export default NextAuth(authOptions)
