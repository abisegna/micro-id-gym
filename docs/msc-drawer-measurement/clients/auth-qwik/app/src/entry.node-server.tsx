import { createQwikCity } from "@builder.io/qwik-city/middleware/node"
import qwikCityPlan from "@qwik-city-plan"
import { manifest } from "@qwik-client-manifest"
import render from "./entry.ssr"
import { createServer } from "node:http"

const PORT = Number(process.env.PORT ?? 3004)
const { router, notFound, staticFile } = createQwikCity({ render, qwikCityPlan, manifest })

const server = createServer()
server.on("request", (req, res) => {
  staticFile(req, res, () => {
    router(req, res, () => {
      notFound(req, res, () => {})
    })
  })
})
server.listen(PORT, "0.0.0.0")
