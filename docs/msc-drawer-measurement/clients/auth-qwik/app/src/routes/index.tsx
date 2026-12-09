import { component$ } from "@builder.io/qwik"
import { useSession } from "./plugin@auth"

export default component$(() => {
  const session = useSession()
  return session.value?.user
    ? <p>Signed in as {session.value.user.email}</p>
    : <p>You are not signed in. <a href="/auth/signin">Sign in</a></p>
})
