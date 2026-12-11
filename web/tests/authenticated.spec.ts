import { readFile } from "node:fs/promises"
import { expect, test } from "@playwright/test"
import type { Page } from "@playwright/test"

async function signIn(page: Page, token: string) {
  await page.getByRole("button", { name: "Sign in", exact: true }).click()
  const modal = page.getByRole("dialog")
  await expect(modal.getByLabel("Registry access token")).toBeVisible()
  await modal.getByLabel("Registry access token").fill(token)
  await modal.getByRole("button", { name: "Sign in", exact: true }).click()
  await expect(modal).not.toBeVisible()
}

test("real browser session publishes a private package, browses its archive, and inspects operator state", async ({ page, context, browser, baseURL }, result) => {
  const local = new URL(baseURL ?? "")
  expect(local.hostname).toBe("127.0.0.1")
  const boundary = (target: URL) => target.origin === local.origin
  await context.route("**/*", async (route) => {
    if (boundary(new URL(route.request().url()))) await route.continue()
    else await route.abort()
  })
  const credentialFile = process.env.INFRACAIRN_LIVE_TOKEN_FILE
  const fixture = process.env.INFRACAIRN_LIVE_ARCHIVE
  if (!credentialFile || !fixture) throw new Error("Run the authenticated path with tests/serve-authenticated.py.")
  const token = (await readFile(credentialFile, "utf8")).trim()
  await page.goto("/")
  await expect(page.getByRole("heading", { name: "No packages are available" })).toBeVisible()
  await signIn(page, token)
  const session = (await context.cookies(local.href)).find((cookie) => cookie.name === "infracairn_session")
  expect(session?.httpOnly).toBe(true)
  expect(session?.sameSite).toBe("Strict")
  expect(session?.value === token).toBe(false)

  await page.getByRole("link", { name: "Publish", exact: true }).click()
  await page.getByLabel("Namespace", { exact: true }).fill("browser")
  await page.getByLabel("Package name").fill("gateway")
  await page.getByLabel("System", { exact: true }).fill("aws")
  await page.getByLabel("Version", { exact: true }).fill("1.0.0")
  await page.getByLabel("Display title", { exact: false }).fill("Gateway fixture")
  await page.getByLabel("Module archive", { exact: false }).setInputFiles(fixture)
  await page.getByRole("button", { name: "Review upload" }).click()
  await expect(page.getByText("Archive SHA-256", { exact: true })).toBeVisible()
  await page.getByRole("button", { name: "Submit candidate" }).click()
  await expect(page.getByText("Candidate recorded")).toBeVisible()
  await page.getByRole("link", { name: "Open release" }).click()
  await expect(page.getByRole("heading", { name: "Gateway fixture", level: 1 })).toBeVisible()
  const candidateURL = page.url()
  await page.getByRole("link", { name: "Install status", exact: true }).click()
  await expect(page.getByRole("heading", { name: "Candidate release" })).toBeVisible()
  await expect(page.getByRole("textbox", { name: "Configuration" })).toHaveCount(0)

  const anonymous = await browser.newContext()
  try {
    await anonymous.route("**/*", async (route) => {
      if (boundary(new URL(route.request().url()))) await route.continue()
      else await route.abort()
    })
    const outside = await anonymous.newPage()
    await outside.goto(candidateURL)
    await expect(outside.getByRole("heading", { name: "This page is unavailable" })).toBeVisible()
    await expect(outside.getByText("Gateway fixture")).toHaveCount(0)
  } finally { await anonymous.close() }

  await page.getByRole("link", { name: "Overview", exact: true }).click()
  await page.locator("summary").filter({ hasText: "Manage this release" }).click()
  await page.getByLabel("Audit reason").fill("Approved the exact reviewed fixture bytes")
  await page.getByRole("checkbox", { name: /Apply this decision/ }).check()
  await page.getByRole("button", { name: "Apply decision" }).click()
  await expect(page.getByText("Published", { exact: true }).first()).toBeVisible()
  await page.getByRole("navigation", { name: "Release sections" }).getByRole("link", { name: "Install", exact: true }).click()
  await expect(page.getByRole("textbox", { name: "Configuration" })).toHaveValue(/version = "1\.0\.0"/)

  await page.getByRole("link", { name: "Documentation", exact: true }).press("Enter")
  await expect(page.getByRole("heading", { name: "Gateway 1.0.0", exact: true })).toBeVisible()
  await page.getByRole("link", { name: "Basic usage", exact: true }).press("Enter")
  await expect(page.getByRole("heading", { name: "examples/basic", exact: true })).toBeFocused()
  await expect(page.getByText("The example sets the gateway name.")).toBeVisible()
  await page.getByText("Indexed files", { exact: true }).press("Enter")
  await expect(page.getByText("examples/basic/main.tf", { exact: true })).toBeVisible()
  await page.evaluate(() => window.scrollTo(0, 0))
  await page.screenshot({ path: result.outputPath("module-documentation.png"), fullPage: true, animations: "disabled" })
  await page.getByRole("link", { name: "Submodules", exact: true }).press("Enter")
  await page.getByRole("link", { name: "modules/routing", exact: true }).press("Enter")
  await expect(page.getByText("No README was indexed for this path.")).toBeVisible()
  await expect(page.getByText("Terraform configuration indexed", { exact: true })).toBeVisible()
  const documentationURL = page.url()

  await page.getByRole("link", { name: "Operations", exact: true }).click()
  await page.getByLabel("Namespace", { exact: true }).fill("browser")
  await page.getByRole("button", { name: "Show events" }).click()
  await expect(page.getByText("Approved the exact reviewed fixture bytes")).toBeVisible()

  const operations = page.getByRole("navigation", { name: "Operations sections" })
  await expect(operations.getByRole("link", { name: "Source deliveries" })).toHaveCount(0)
  await operations.getByRole("link", { name: "Mirrors", exact: true }).press("Enter")
  await page.getByRole("link", { name: "registry.browser.example/browser/random 3.7.2" }).press("Enter")
  await expect(page.getByText("Suppressed by policy", { exact: true })).toBeVisible()
  await expect(page.getByText("No release recorded", { exact: true })).toBeVisible()
  await expect(page.getByRole("button", { name: "Review sync" })).toHaveCount(0)
  await page.getByRole("button", { name: "Check registry state" }).press("Enter")
  await expect(page.getByText("The intent is suppressed by policy.")).toBeVisible()
  await operations.getByRole("link", { name: "Recovery", exact: true }).press("Enter")
  await expect(page.getByText("Ordinary operation", { exact: true })).toBeVisible()
  await expect(page.getByText("Lease expiry", { exact: true })).toHaveCount(0)

  await page.getByRole("button", { name: "Account" }).click()
  await page.getByRole("button", { name: "Sign out", exact: true }).click()
  await expect(page.getByRole("link", { name: "Publish", exact: true })).toHaveCount(0)
  await page.goto(documentationURL)
  await expect(page.getByRole("heading", { name: "This page is unavailable" })).toBeVisible()
  await expect(page.getByText("modules/routing", { exact: true })).toHaveCount(0)
  await page.goto(candidateURL)
  await expect(page.getByRole("heading", { name: "This page is unavailable" })).toBeVisible()
  await expect(page.getByText("Gateway fixture")).toHaveCount(0)
})

test("real signed provider release renders recorded declarations and exact schema comparison", async ({ page, context, baseURL }, result) => {
  const local = new URL(baseURL ?? "")
  expect(local.hostname).toBe("127.0.0.1")
  const denied: string[] = []
  await context.route("**/*", (route) => {
    const url = new URL(route.request().url())
    if (url.origin === local.origin) return route.continue()
    denied.push(url.origin)
    return route.abort()
  })
  const credentialFile = process.env.INFRACAIRN_LIVE_PROVIDER_TOKEN_FILE
  const fixtures = process.env.INFRACAIRN_LIVE_PROVIDER_SCHEMA_RELEASES
  if (!credentialFile || !fixtures) throw new Error("Run the authenticated path with tests/serve-authenticated.py.")
  const releases = JSON.parse(fixtures) as Record<string, { id: string; archiveSHA256: string }>
  const baseline = releases["1.0.0"]
  const latest = releases["1.1.0"]
  const capture = async (name: string) => {
    await page.evaluate(() => window.scrollTo(0, 0))
    await page.screenshot({ path: result.outputPath(name), fullPage: true, animations: "disabled" })
  }
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto("/?q=edge_gateway")
  await expect(page.getByRole("heading", { name: "No matching packages" })).toBeVisible()
  await expect(page.getByRole("link", { name: /browser\/edge/ })).toHaveCount(0)
  await signIn(page, (await readFile(credentialFile, "utf8")).trim())
  const resultList = page.getByRole("list", { name: "Packages", exact: true })
  await expect(resultList.getByRole("listitem")).toHaveCount(1)
  await expect(resultList.getByRole("link", { name: /browser\/edge/ })).toHaveAttribute("href", `/releases/${latest.id}`)
  await page.goto(`/releases/${latest.id}?tab=schema`)
  await expect(page.getByRole("heading", { name: "Edge provider fixture", level: 1 })).toBeVisible()
  await page.getByLabel("Schema context").selectOption("linux/amd64/terraform/1.11.4")
  await page.getByText("Projection provenance", { exact: true }).press("Enter")
  await expect(page.getByText(latest.archiveSHA256, { exact: true })).toBeVisible()
  await expect(page.getByText("Recorded by", { exact: true })).toBeVisible()
  await page.getByText("Projection provenance", { exact: true }).press("Enter")
  await page.getByRole("link", { name: /edge_gateway/ }).press("Enter")
  await expect(page.getByRole("heading", { name: "edge_gateway", exact: true })).toBeFocused()
  const required = page.locator("summary").filter({ hasText: "routing_domain" })
  await expect(required).toContainText(/string.*Required/)
  await page.locator("summary").filter({ hasText: "endpoint" }).press("Enter")
  await expect(page.getByText("cidr", { exact: true })).toBeVisible()
  await capture("provider-schema-browse.png")

  await page.getByRole("link", { name: "Compare versions", exact: true }).press("Enter")
  await expect(page.getByLabel("Baseline version")).toHaveValue(baseline.id)
  await expect(page.getByText("Breaking", { exact: true })).toBeVisible()
  await expect(page.getByText(/\/attributes\/routing_domain$/)).toBeVisible()
  await expect(page.getByText(/Uncompared sections/)).toBeVisible()
  await capture("provider-schema-compare.png")
  await page.setViewportSize({ width: 375, height: 812 })
  await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(375)
  await capture("provider-schema-compare-narrow.png")
  await page.getByLabel("Schema context").selectOption("linux/amd64/opentofu/1.10.3")
  await expect(page.getByRole("heading", { name: "Matching provider schemas unavailable" })).toBeVisible()
  await expect(page.getByText("Breaking", { exact: true })).toHaveCount(0)
  expect(denied).toEqual([])
})

test("real attestation metadata and deployment reports respect exact artifact and reporter scope", async ({ page, context, baseURL }) => {
  const origin = new URL(baseURL ?? "").origin
  const fixtures = process.env.INFRACAIRN_LIVE_PROVIDER_SCHEMA_RELEASES
  const attestationID = process.env.INFRACAIRN_LIVE_ATTESTATION_ID
  const reporterFile = process.env.INFRACAIRN_LIVE_REPORTER_TOKEN_FILE
  const adminFile = process.env.INFRACAIRN_LIVE_TOKEN_FILE
  if (!fixtures || !attestationID || !reporterFile || !adminFile) throw new Error("Run the authenticated path with tests/serve-authenticated.py.")
  const latest = (JSON.parse(fixtures) as Record<string, { id: string; archiveSHA256: string }>)["1.1.0"]
  const observations = `/api/v1/releases/${latest.id}/deployments`
  const document = `/api/v1/releases/${latest.id}/attestations/${attestationID}`
  const calls: string[] = []
  await context.route("**/*", (route) => {
    const url = new URL(route.request().url())
    calls.push(url.pathname)
    return url.origin === origin ? route.continue() : route.abort()
  })
  await page.goto(`/releases/${latest.id}?tab=evidence&attestation=${attestationID}`)
  await expect(page.getByRole("heading", { name: "This page is unavailable" })).toBeVisible()
  expect(calls).not.toContain(observations)
  const reporterRead = page.waitForResponse((response) => new URL(response.url()).pathname === observations)
  await signIn(page, (await readFile(reporterFile, "utf8")).trim())
  const reportResponse = await reporterRead
  expect(reportResponse.status()).toBe(200)
  const reports = await reportResponse.json() as { deployments: Array<{ report: { profile: string } }> }
  expect(reports.deployments.map(({ report }) => report.profile)).toEqual(["browser-rollout"])
  const attestation = page.getByRole("region", { name: "Artifact attestations" })
  await expect(attestation.locator("summary")).toBeFocused()
  await expect(attestation.getByText("fixture-attestor", { exact: true })).toBeVisible()
  await expect(attestation.getByText(latest.archiveSHA256, { exact: true })).toBeVisible()
  await expect(attestation.getByRole("textbox")).toHaveValue(`infracairn attest show ${latest.id} ${attestationID}`)
  await expect(page.getByText("unfetched-sbom-component", { exact: true })).toHaveCount(0)
  expect(calls).not.toContain(document)

  const deployments = page.getByRole("region", { name: "Deployment observations" })
  await deployments.locator("summary").filter({ hasText: "browser-rollout" }).press("Enter")
  await expect(deployments.getByText("Deployment reported", { exact: true })).toBeVisible()
  await expect(deployments.getByText("fixture/observe", { exact: true })).toBeVisible()
  await expect(deployments.getByText("operator-rollout", { exact: true })).toHaveCount(0)
  await expect(page.getByText("No compatibility result reported", { exact: true })).toBeVisible()
  await page.getByRole("button", { name: "Account", exact: true }).press("Enter")
  await page.getByRole("button", { name: "Sign out", exact: true }).press("Enter")
  await expect(page.getByRole("heading", { name: "This page is unavailable" })).toBeVisible()
  await expect(deployments).toHaveCount(0)

  await signIn(page, (await readFile(adminFile, "utf8")).trim())
  await expect(deployments.getByText("operator-rollout", { exact: true })).toBeVisible()
  await expect(deployments.getByText("browser-rollout", { exact: true })).toBeVisible()
  expect(calls).not.toContain(document)
})
