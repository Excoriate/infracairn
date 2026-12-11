import { readFile } from "node:fs/promises"
import { expect, test } from "@playwright/test"

test("real browser session stages, promotes, audits, and conceals a private package on logout", async ({ page, context, browser, baseURL }) => {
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
  await page.getByRole("button", { name: "Sign in", exact: true }).click()
  const modal = page.getByRole("dialog")
  await expect(modal.getByLabel("Registry access token")).toBeVisible()
  await modal.getByLabel("Registry access token").fill(token)
  await modal.getByRole("button", { name: "Sign in", exact: true }).click()
  await expect(modal).not.toBeVisible()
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

  await page.getByRole("link", { name: "Operations", exact: true }).click()
  await page.getByLabel("Namespace", { exact: true }).fill("browser")
  await page.getByRole("button", { name: "Show events" }).click()
  await expect(page.getByText("Approved the exact reviewed fixture bytes")).toBeVisible()

  await page.getByRole("button", { name: "Account" }).click()
  await page.getByRole("button", { name: "Sign out", exact: true }).click()
  await expect(page.getByRole("link", { name: "Publish", exact: true })).toHaveCount(0)
  await page.goto(candidateURL)
  await expect(page.getByRole("heading", { name: "This page is unavailable" })).toBeVisible()
  await expect(page.getByText("Gateway fixture")).toHaveCount(0)
})
