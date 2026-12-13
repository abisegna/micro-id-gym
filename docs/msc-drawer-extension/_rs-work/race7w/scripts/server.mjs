import http from "node:http";
import { toNodeHandler } from "better-auth/node";
import { auth } from "./auth.mjs";
const handler = toNodeHandler(auth);
http.createServer((req, res) => {
  if (req.url.startsWith("/api/auth")) return handler(req, res);
  res.writeHead(req.url.startsWith("/sign-in") ? 200 : 404, { "content-type": "text/plain" });
  res.end(req.url.startsWith("/sign-in") ? "sign in" : "not found");
}).listen(3000, "0.0.0.0", () => console.log("listening"));
