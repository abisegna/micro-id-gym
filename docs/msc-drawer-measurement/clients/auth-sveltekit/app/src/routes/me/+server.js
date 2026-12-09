// Page after login (server side): 200 with the user's email only with a valid Auth.js session.
import { json } from "@sveltejs/kit"

export async function GET({ locals }) {
  const session = await locals.auth()
  if (!session?.user) return json({ error: "not signed in" }, { status: 401 })
  return json({ email: session.user.email ?? null })
}
