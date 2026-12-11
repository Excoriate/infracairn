import { randomUUID } from "node:crypto"
import { defineConfig, devices } from "@playwright/test"

const localURL = "http://127.0.0.1:4182"
const liveURL = process.env.INFRACAIRN_LIVE_URL
const liveCredentials = process.env.INFRACAIRN_LIVE_TOKEN_FILE
const suite = liveCredentials ? "authenticated" : liveURL ? "live" : "fixture"
const inheritedRun = process.env.INFRACAIRN_PLAYWRIGHT_RUN_ID
const runId = inheritedRun && /^[a-f0-9-]{36}$/.test(inheritedRun) ? inheritedRun : randomUUID()
// Workers reload this config and need the runner's output directory.
process.env.INFRACAIRN_PLAYWRIGHT_RUN_ID = runId

export default defineConfig({
  testDir: "./tests",
  testMatch: `${suite}.spec.ts`,
  outputDir: `test-results/${suite}-${runId}`,
  workers: 2,
  retries: 0,
  reporter: "line",
  use: {
    ...devices["Desktop Chrome"],
    baseURL: liveURL || localURL,
    colorScheme: "light",
    trace: liveCredentials ? "off" : "retain-on-failure",
    launchOptions: { executablePath: process.env.CHROME_PATH },
  },
  webServer: liveURL ? undefined : {
    command: "npm run dev -- --port 4182 --strictPort",
    url: localURL,
    reuseExistingServer: false,
  },
})
