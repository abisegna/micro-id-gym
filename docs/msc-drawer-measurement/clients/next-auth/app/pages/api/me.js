// Page after login (server side): 200 with the user's email only with a valid NextAuth session.
import { getServerSession } from "next-auth/next"
import { authOptions } from "./auth/[...nextauth]"

export default async function handler(req, res) {
  const session = await getServerSession(req, res, authOptions)
  if (!session) return res.status(401).json({ error: "not signed in" })
  res.status(200).json({ email: session.user?.email ?? null })
}
