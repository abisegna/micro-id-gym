import { auth } from "./auth.mjs";
import { getMigrations } from "better-auth/db/migration";
const { runMigrations, toBeAdded, toBeCreated } = await getMigrations(auth.options);
console.log("tables to create:", (toBeCreated||[]).map(t=>t.table).join(", "));
await runMigrations();
console.log("MIGRATE_DONE");
process.exit(0);
