import { spawn } from "node:child_process"
import { once } from "node:events"
import { mkdtemp, rm } from "node:fs/promises"
import { createServer as createHTTPServer } from "node:http"
import { constants, tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath } from "node:url"

const root = fileURLToPath(new URL("../", import.meta.url))
const playwright = fileURLToPath(import.meta.resolve("@playwright/test/cli"))
const env = { ...process.env }
delete env.INFRACAIRN_PLAYWRIGHT_RUN_ID
delete env.INFRACAIRN_FIXTURE_URL

let child
let interrupted = false
function stop(signal) {
  if (interrupted) return
  interrupted = true
  process.exitCode = 128 + constants.signals[signal]
  child?.kill(signal)
}
const interrupt = () => stop("SIGINT")
const terminate = () => stop("SIGTERM")

async function run() {
  if (interrupted) return
  child = spawn(process.execPath, [playwright, "test", ...process.argv.slice(2)], { cwd: root, env, stdio: "inherit" })
  const [code, signal] = await once(child, "exit")
  if (!interrupted) process.exitCode = code ?? (128 + (constants.signals[signal] ?? 1))
}

async function fixtures() {
  const { createServer } = await import("vite")
  const cacheDir = await mkdtemp(join(tmpdir(), "infracairn-vite-fixture-"))
  let vite
  let server
  try {
    vite = await createServer({
      root,
      configFile: false,
      cacheDir,
      server: { middlewareMode: true, hmr: false, ws: false },
    })
    if (interrupted) return
    server = createHTTPServer(vite.middlewares)
    const listening = once(server, "listening")
    server.listen(0, "127.0.0.1")
    await listening
    const address = server.address()
    if (!address || typeof address === "string" || address.address !== "127.0.0.1" || !address.port) {
      throw new Error("The fixture app did not bind to a loopback port.")
    }
    env.INFRACAIRN_FIXTURE_URL = `http://${address.address}:${address.port}`
    console.error(`Fixture app: ${env.INFRACAIRN_FIXTURE_URL}`)
    await run()
  } finally {
    try { await Promise.all([server?.[Symbol.asyncDispose](), vite?.close()]) }
    finally { await rm(cacheDir, { recursive: true, force: true }) }
  }
}

process.once("SIGINT", interrupt)
process.once("SIGTERM", terminate)
try {
  if (env.INFRACAIRN_LIVE_URL || env.INFRACAIRN_LIVE_TOKEN_FILE) await run()
  else await fixtures()
} finally {
  process.off("SIGINT", interrupt)
  process.off("SIGTERM", terminate)
}
