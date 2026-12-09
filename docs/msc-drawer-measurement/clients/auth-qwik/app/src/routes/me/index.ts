// Page after login (server side): 200 with the user's email only with a valid Auth.js session
// (session read from event.sharedMap, as in the @auth/qwik "Authorization" section).
import type { RequestHandler } from "@builder.io/qwik-city"

export const onGet: RequestHandler = (event) => {
  const session = event.sharedMap.get("session")
  if (!session?.user) {
    event.json(401, { error: "not signed in" })
    return
  }
  event.json(200, { email: session.user.email ?? null })
}
