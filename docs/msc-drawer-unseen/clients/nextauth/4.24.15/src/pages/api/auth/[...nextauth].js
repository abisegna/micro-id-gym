// Next.js application with next-auth v4 and two OIDC providers (two Keycloak clients of the same realm), used unchanged
// with next-auth 4.24.14 (affected by GHSA-x445-f3h2-j279) and 4.24.15 (fixed). Each provider relies on the state check
// only (no PKCE), the precondition of the advisory. The library performs the flow, the checks and the token request.
import NextAuth from 'next-auth'
const KC = 'http://localhost:8080/realms/msc-study'
// KC_A_ISSUER / KC_B_ISSUER: for the related-tool runs only (PrOfESSOS's Honest and Attacker OP); default Keycloak
const ISS = { 'kc-a': process.env.KC_A_ISSUER || KC, 'kc-b': process.env.KC_B_ISSUER || KC }
const provider = (id, clientId) => ({
  id, name: id, type: 'oauth', wellKnown: ISS[id] + '/.well-known/openid-configuration', idToken: true,
  clientId, clientSecret: process.env.CLIENT_SECRET, authorization: { params: { scope: 'openid profile email' } },
  checks: ['state'],
  profile: (p) => ({ id: p.sub, name: p.preferred_username, email: p.email })
})
export default NextAuth({
  secret: process.env.NEXTAUTH_SECRET,
  providers: [provider('kc-a', 'msc-unseen-nextauth-a'), provider('kc-b', 'msc-unseen-nextauth-b')],
  session: { strategy: 'jwt' }
})
