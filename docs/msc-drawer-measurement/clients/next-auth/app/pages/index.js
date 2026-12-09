// Landing page, rendered on the server.
import { getServerSession } from "next-auth/next"
import { authOptions } from "./api/auth/[...nextauth]"

export async function getServerSideProps({ req, res }) {
  const session = await getServerSession(req, res, authOptions)
  return { props: { email: session?.user?.email ?? null } }
}

export default function Home({ email }) {
  return email
    ? <p>Signed in as {email}</p>
    : <p>Not signed in. <a href="/api/auth/signin">Sign in</a></p>
}
