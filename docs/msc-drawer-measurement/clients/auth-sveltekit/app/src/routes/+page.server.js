export const load = async (event) => ({ session: await event.locals.auth() })
