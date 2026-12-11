import { createHash } from "node:crypto"
import { expect, test } from "@playwright/test"
import type { Page } from "@playwright/test"
import axe from "axe-core"
import type { Identity } from "../src/model"
import { admin, candidateID, firstID, latestID, packages, previous, privatePackage, release, staged } from "./data"

const mirrorID = "9".repeat(64)

type Fixture = {
  user?: Identity
  delays?: Record<string, number>
  uploads?: string[]
  media?: string[]
  invalidSession?: boolean
  oidc?: boolean
  comparisons?: string[]
  versionFailure?: boolean
  identityDelay?: number
}

async function fixture(page: Page, options: Fixture = {}) {
  let user = options.user
  let invalidSession = options.invalidSession ?? false
  let uploadAttempt = 0
  let versionAttempt = 0
  await page.route("**/*", async (route) => {
    const req = route.request()
    const url = new URL(req.url())
    if (url.hostname !== "127.0.0.1") {
      options.media?.push(url.href)
      await route.abort()
      return
    }
    const pathname = url.pathname
    if (!pathname.startsWith("/api/v1/")) { await route.continue(); return }
    const endpoint = pathname.slice("/api/v1/".length)
    const respond = (json: unknown, status = 200) => route.fulfill({ json, status })
    if (endpoint === "whoami") {
      if (options.identityDelay) await new Promise((resolve) => setTimeout(resolve, options.identityDelay))
      if (invalidSession) { await respond({ code: "invalid_credential", message: "Invalid or expired" }, 401); return }
      await respond({ ...(user ?? { actor: "", roles: [] }), oidc: options.oidc === true })
    } else if (endpoint === "session") {
      if (req.method() === "DELETE") {
        user = undefined
        invalidSession = false
        await route.fulfill({ status: 204 })
      } else {
        const { token } = req.postDataJSON()
        if (token !== "browser-test-token") { await respond({ code: "invalid_credential", message: "Invalid or expired" }, 401); return }
        user = admin
        invalidSession = false
        await respond(user)
      }
    } else if (invalidSession) {
      await respond({ code: "invalid_credential", message: "Invalid or expired" }, 401)
    } else if (endpoint === "catalog") {
      const term = url.searchParams.get("q") || ""
      if (options.delays?.[term]) await new Promise((resolve) => setTimeout(resolve, options.delays?.[term]))
      const allowed = user?.roles.includes("admin") ? [privatePackage, ...packages] : packages
      try {
        await respond({ packages: allowed.filter(({ address }) => Object.values(address).join("/").includes(term)) })
      } catch {
        // The browser is allowed to cancel an outdated query.
      }
    } else if (endpoint === "releases" && req.method() === "POST") {
      options.uploads?.push(req.postData() ?? "")
      uploadAttempt += 1
      if (uploadAttempt === 1) { await respond({ code: "version_conflict", message: "This coordinate already identifies different bytes." }, 409); return }
      await respond(staged, 201)
    } else if (endpoint === "releases") {
      versionAttempt += 1
      if (options.versionFailure && versionAttempt === 1) {
        await respond({ code: "unavailable", message: "Version listing is temporarily unavailable." }, 503)
        return
      }
      await respond({ releases: url.searchParams.get("include") === "history" ? [staged, release, previous] : [release, previous] })
    } else if (endpoint === `releases/${latestID}`) {
      await respond(release)
    } else if (endpoint === `releases/${firstID}`) {
      await respond(previous)
    } else if (endpoint === `releases/${mirrorID}`) {
      const { archive, contract, system, ...base } = release.manifest
      const mirrored = {
        ...release, id: mirrorID,
        manifest: {
          ...base, title: "Random mirror", kind: "mirror", namespace: "hashicorp", name: "random", origin: "registry.opentofu.org", version: "3.7.2",
          protocols: ["5.0"], platforms: [{ os: "linux", arch: "arm64", archive: { filename: "terraform-provider-random_3.7.2_linux_arm64.zip", size: 12, sha256: "a".repeat(64) } }],
        },
      }
      await respond(mirrored)
    } else if (endpoint === `releases/${candidateID}` && user) {
      await respond(staged)
    } else if (endpoint === "compare") {
      options.comparisons?.push(url.search)
      await respond({ changes: [
        { kind: "input.required", severity: "breaking", subject: "var.owner", message: "A new input is required.", before_value: "Not declared", after_value: "required string", after: { file: "variables.tf", line: 12 } },
        { kind: "move.removed", severity: "review", subject: "aws_vpc.legacy", message: "A historical address move was removed.", before: { file: "moved.tf", line: 1 } },
      ] })
    } else if (endpoint === "status") {
      await respond({ database: "ready", storage: "azure", storage_status: "unavailable" }, 503)
    } else if (endpoint === "namespaces/platform/audit") {
      await respond({ events: [{ id: "event-001", namespace: "platform", release_id: latestID, actor: "fixture-admin", action: "release.promoted", reason: "Upgrade rehearsal reviewed", time: "2026-03-22T13:44:00Z" }] })
    } else {
      await respond({ code: "not_found", message: "Resource not found." }, 404)
    }
  })
}

test("search retains the query and keyboard focus when returning", async ({ page }) => {
  await fixture(page)
  await page.goto("/")
  const search = page.getByRole("searchbox", { name: "Search packages" })
  await search.fill("network")
  await search.press("Enter")
  const row = page.getByRole("link", { name: /platform\/network\/aws Private network foundations/ })
  await expect(row).toBeVisible()
  await expect(page.getByText("1 package shown")).toBeVisible()
  await row.click()
  await expect(page.getByRole("heading", { name: "Network", exact: true })).toBeVisible()
  await page.goBack()
  await expect(search).toHaveValue("network")
  await expect(row).toBeFocused()
  await expect(page.getByText("not-an-authorized-package")).toHaveCount(0)
})

test("catalog breadcrumb restores the originating result after other release tabs", async ({ page }) => {
  await fixture(page)
  await page.goto("/?q=network&kind=module")
  const row = page.getByRole("link", { name: /platform\/network\/aws Private network foundations/ })
  await row.click()
  await page.getByRole("link", { name: "Contract", exact: true }).click()
  await page.getByRole("link", { name: "← Catalog", exact: true }).click()
  await expect(page.getByRole("searchbox")).toHaveValue("network")
  await expect(page.getByRole("button", { name: "Modules", exact: true })).toHaveAttribute("aria-pressed", "true")
  await expect(row).toBeFocused()
})

test("compare fixes a shareable baseline and does not silently reverse the direction", async ({ page }) => {
  const calls: string[] = []
  await fixture(page, { comparisons: calls })
  await page.goto(`/releases/${latestID}?tab=compare`)
  await expect(page).toHaveURL(new RegExp(`before=${firstID}$`))
  await expect(page.getByLabel("Baseline", { exact: true })).toHaveValue(firstID)
  await expect(page.getByText("1 potentially breaking change")).toBeVisible()

  await page.goto(`/releases/${firstID}?tab=compare`)
  await expect(page.getByRole("heading", { name: "Choose the comparison direction" })).toBeVisible()
  expect(calls).toHaveLength(1)
  await page.getByLabel("Baseline", { exact: true }).selectOption(latestID)
  await expect(page).toHaveURL(new RegExp(`before=${latestID}$`))
  await expect(page.getByText("1 potentially breaking change")).toBeVisible()
  expect(calls[1]).toBe(`?before=${latestID}&after=${firstID}`)
})

test("comparison retries an unavailable version listing without alleging an empty history", async ({ page }) => {
  await fixture(page, { versionFailure: true })
  await page.goto(`/releases/${latestID}?tab=compare`)
  await expect(page.getByRole("alert")).toContainText("Version listing is temporarily unavailable.")
  await expect(page.getByText("No comparison release available", { exact: true })).toHaveCount(0)
  await page.getByRole("button", { name: "Try again", exact: true }).click()
  await expect(page.getByText("1 potentially breaking change")).toBeVisible()
  await expect(page).toHaveURL(new RegExp(`before=${firstID}$`))
})

test("direct operator navigation waits for a slow identity acknowledgement", async ({ page }) => {
  await fixture(page, { user: admin, identityDelay: 900 })
  await page.goto("/operate")
  await expect(page.getByText("Checking registry access…")).toBeVisible()
  await expect(page.getByText("Operator access is required", { exact: true })).toHaveCount(0)
  await expect(page.getByRole("heading", { name: "Dependency status", exact: true })).toBeVisible()
})

test("late search results cannot replace a newer query", async ({ page }) => {
  await fixture(page, { delays: { network: 850 } })
  await page.goto("/")
  await expect(page.getByText("3 packages shown")).toBeVisible()
  const search = page.getByRole("searchbox")
  await search.fill("network")
  await search.press("Enter")
  await search.fill("oidc")
  await search.press("Enter")
  await expect(page.getByRole("link", { name: /foundations\/oidc\/github Short-lived/ })).toBeVisible()
  await expect(page.getByText("1 package shown")).toBeVisible()
  await expect(page.getByRole("link", { name: /platform\/network\/aws Private network/ })).toHaveCount(0)
})

test("contract details disclose nested types and avoid sensitive value disclosure", async ({ page }) => {
  const outbound: string[] = []
  await fixture(page, { media: outbound })
  await page.goto(`/releases/${latestID}`)
  await expect(page.getByText("Private endpoints are now enabled by default.")).toBeVisible()
  await expect(page.getByRole("link", { name: "External badge" })).toBeVisible()
  await expect(page.locator("img[src*='fixture.invalid']")).toHaveCount(0)
  expect(outbound).toEqual([])
  await page.getByRole("link", { name: "Contract", exact: true }).click()
  const configInput = page.locator("summary").filter({ hasText: "network_configuration" })
  await configInput.focus()
  await configInput.press("Enter")
  await expect(page.getByText("enable_private_endpoint", { exact: true })).toBeVisible()
  await expect(page.getByRole("link", { name: "variables.tf:12" }).first()).toHaveAttribute("href", /^https:\/\/github.com\/example\/network\/blob\/a1b2c3d4\/variables\.tf#L12$/)
  const secret = page.locator("summary").filter({ hasText: "secret_key" })
  await secret.click()
  await expect(page.getByText("Redacted", { exact: true })).toBeVisible()
  await expect(page.getByText("must-not-render")).toHaveCount(0)
})

test("install defaults to an exact release and has an accessible clipboard fallback", async ({ page }) => {
  await fixture(page)
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", { value: { writeText: async () => { throw new Error("blocked by fixture") } } })
  })
  await page.goto(`/releases/${latestID}?tab=install`)
  const snippet = page.getByRole("textbox", { name: "Configuration" })
  await expect(snippet).toHaveValue(/version = "2\.3\.0"/)
  const copy = page.locator(".code-block").filter({ has: snippet }).getByRole("button", { name: "Copy" })
  await copy.click()
  await expect(snippet).toBeFocused()
  await expect(page.getByText("Clipboard access is unavailable.", { exact: false })).toBeVisible()
  await page.getByRole("checkbox", { name: /Permit later patch releases/ }).check()
  await expect(snippet).toHaveValue(/version = "~> 2\.3\.0"/)
  await page.getByRole("button", { name: "OpenTofu" }).click()
  await expect(page.getByRole("textbox", { name: "Initialize the working directory" })).toHaveValue("tofu init")
})

test("compare shows actual source consequence and preserves stale and mismatched evidence", async ({ page }) => {
  await fixture(page)
  await page.goto(`/releases/${latestID}?tab=compare&before=${firstID}`)
  await expect(page.getByText("1 potentially breaking change")).toBeVisible()
  await page.locator("summary").filter({ hasText: "A new input is required." }).click()
  await expect(page.getByText("Not declared", { exact: true })).toBeVisible()
  await expect(page.getByText("required string", { exact: true })).toBeVisible()
  const reason = page.locator("summary").filter({ hasText: "A historical address move was removed." })
  await reason.focus()
  await reason.press("Enter")
  await expect(page.getByRole("link", { name: "moved.tf:1" })).toBeVisible()
  await expect(reason).toBeFocused()
  await page.getByRole("link", { name: "Review compatibility evidence" }).click()
  await expect(page.getByText("Mismatched artifact", { exact: true })).toBeVisible()
  await expect(page.getByText("Stale", { exact: true })).toBeVisible()
  await expect(page.getByText("Failed", { exact: true })).toBeVisible()
  await expect(page.getByText("Passed", { exact: true })).toHaveCount(0)
})

test("recover a rejected session, then clear privileged controls on sign out", async ({ page }) => {
  await fixture(page, { invalidSession: true })
  await page.goto("/")
  await expect(page.getByRole("heading", { name: "Sign in to continue" })).toBeVisible()
  await page.getByRole("button", { name: "Sign in", exact: true }).click()
  let modal = page.getByRole("dialog")
  await expect(modal.getByLabel("Registry access token")).toBeFocused()
  await expect(modal.getByRole("link", { name: "Sign in with OpenID Connect" })).toHaveCount(0)
  await modal.getByLabel("Registry access token").fill("browser-test-token")
  await modal.getByRole("button", { name: "Sign in", exact: true }).click()
  await expect(page.getByRole("link", { name: "Publish", exact: true })).toBeVisible()
  await expect(modal).not.toBeVisible()
  await page.getByRole("button", { name: "Account" }).click()
  modal = page.getByRole("dialog")
  await modal.getByRole("button", { name: "Sign out" }).click()
  await expect(page.getByRole("link", { name: "Publish", exact: true })).toHaveCount(0)
  await expect(page.getByText("not-an-authorized-package", { exact: false })).toHaveCount(0)
})

test("sign-in offers the server OpenID route only when advertised", async ({ page }) => {
  await fixture(page, { oidc: true })
  await page.goto("/")
  await expect(page.getByText("3 packages shown")).toBeVisible()
  await page.getByRole("button", { name: "Sign in", exact: true }).click()
  const modal = page.getByRole("dialog")
  await expect(modal.getByLabel("Registry access token")).toBeFocused()
  await expect(modal.getByRole("link", { name: "Sign in with OpenID Connect" })).toHaveAttribute("href", "/auth/oidc/start")
})

test("publishing submits reviewed immutable bytes and retains review after conflict", async ({ page }) => {
  const uploads: string[] = []
  await fixture(page, { user: admin, uploads })
  await page.goto("/publish")
  const file = Buffer.from("independently hashed module fixture")
  await page.getByLabel("Namespace", { exact: true }).fill("platform")
  await page.getByLabel("Package name").fill("network")
  await page.getByLabel("System", { exact: true }).fill("aws")
  await page.getByLabel("Version", { exact: true }).fill("2.4.0")
  await page.getByLabel("Module archive", { exact: false }).setInputFiles({ name: "network.zip", mimeType: "application/zip", buffer: file })
  await page.getByRole("button", { name: "Review upload" }).click()
  const digest = createHash("sha256").update(file).digest("hex")
  await expect(page.getByText(digest)).toBeVisible()
  await page.getByLabel("Version", { exact: true }).fill("2.4.1")
  await expect(page.getByRole("button", { name: "Submit candidate" })).toHaveCount(0)
  await page.getByLabel("Version", { exact: true }).fill("2.4.0")
  await page.getByRole("button", { name: "Review upload" }).click()
  await page.getByRole("button", { name: "Submit candidate" }).click()
  await expect(page.getByRole("alert")).toHaveText("This coordinate already identifies different bytes.")
  await expect(page.getByText(digest)).toBeVisible()
  await page.getByRole("button", { name: "Submit candidate" }).click()
  await expect(page.getByText("Candidate recorded")).toBeVisible()
  expect(uploads).toHaveLength(2)
  for (const body of uploads) {
    expect(body).toContain(`"sha256":"${digest}"`)
    expect(body).toContain("independently hashed module fixture")
    expect(body.indexOf('name="manifest"')).toBeLessThan(body.indexOf('name="artifact"'))
  }
  await page.getByRole("link", { name: "Open release" }).click()
  await page.getByRole("link", { name: "Install status", exact: true }).click()
  await expect(page.getByRole("heading", { name: "Candidate release" })).toBeVisible()
  await expect(page.getByRole("textbox", { name: "Configuration" })).toHaveCount(0)
})

test("provider uploads include protocol, target, detached signature and checksums", async ({ page }) => {
  const uploads: string[] = []
  await fixture(page, { user: admin, uploads })
  await page.goto("/publish")
  await page.getByRole("combobox", { name: "Kind", exact: true }).selectOption("provider")
  await page.getByLabel("Namespace", { exact: true }).fill("platform")
  await page.getByLabel("Package name").fill("fixture")
  await page.getByLabel("Version", { exact: true }).fill("1.0.0")
  await page.getByLabel("Plugin protocols").fill("5.0, 6.0")
  const input = (name: string, value: string) => ({ name, mimeType: "application/octet-stream", buffer: Buffer.from(value) })
  await page.getByLabel("Provider ZIP").setInputFiles(input("terraform-provider-fixture_1.0.0_linux_amd64.zip", "synthetic provider bytes"))
  await page.getByLabel("Checksums file").setInputFiles(input("terraform-provider-fixture_1.0.0_SHA256SUMS", "synthetic checksums fixture"))
  await page.getByLabel("Detached signature").setInputFiles(input("terraform-provider-fixture_1.0.0_SHA256SUMS.sig", "synthetic signature fixture"))
  await page.getByLabel("Armored public signing key").fill("synthetic public value for the fixture")
  await page.getByRole("button", { name: "Review upload" }).click()
  await page.getByRole("button", { name: "Submit candidate" }).click()
  await expect(page.getByRole("alert")).toBeVisible()
  expect(uploads[0]).toContain('"kind":"provider"')
  expect(uploads[0]).toContain('"protocols":["5.0","6.0"]')
  expect(uploads[0]).toContain('"os":"linux","arch":"amd64"')
  expect(uploads[0]).toContain('"signing_key":{"ascii_armor":"synthetic public value for the fixture"}')
  for (const payload of ["synthetic provider bytes", "synthetic checksums fixture", "synthetic signature fixture"]) {
    expect(uploads[0]).toContain(payload)
  }
})

test("mirror install and platform views preserve the upstream address and scope", async ({ page }) => {
  await fixture(page)
  await page.goto(`/releases/${mirrorID}?tab=install`)
  await expect(page.getByRole("heading", { name: "Random mirror" })).toBeVisible()
  await expect(page.getByRole("textbox", { name: "Configuration", exact: true })).toHaveValue(/source  = "registry\.opentofu\.org\/hashicorp\/random"/)
  await expect(page.getByRole("textbox", { name: "CLI network mirror configuration" })).toHaveValue(/exclude = \["registry\.opentofu\.org\/hashicorp\/random"\]/)
  await page.getByRole("link", { name: "Platforms", exact: true }).click()
  await expect(page.getByText("linux / arm64", { exact: true })).toBeVisible()
  await expect(page.getByRole("link", { name: "Compare", exact: true })).toHaveCount(0)
})

test("operations keeps database readiness and configured storage distinguishable", async ({ page }) => {
  await fixture(page, { user: admin })
  await page.goto("/operate")
  await expect(page.getByText("Azure Blob", { exact: false })).toBeVisible()
  await expect(page.getByText("Unavailable", { exact: true })).toBeVisible()
  await expect(page.getByText("Ready", { exact: true })).toBeVisible()
  await page.getByLabel("Namespace", { exact: true }).fill("platform")
  await page.getByRole("button", { name: "Show events" }).click()
  await expect(page.getByText("Upgrade rehearsal reviewed")).toBeVisible()
})

test("small-screen layouts reflow, preserve focus, and honor reduced-motion", async ({ page }) => {
  await fixture(page)
  await page.setViewportSize({ width: 320, height: 812 })
  await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
  await page.goto(`/releases/${latestID}?tab=contract`)
  const input = page.locator("summary").filter({ hasText: "network_configuration" })
  await input.focus()
  await input.press("Enter")
  await expect(input).toBeFocused()
  const motion = await input.locator("+ .contract-record__body").evaluate((body) => ({
    reduction: matchMedia("(prefers-reduced-motion: reduce)").matches,
    duration: getComputedStyle(body).animationDuration,
  }))
  expect(motion).toEqual({ reduction: true, duration: "0s" })
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320)
  await page.addScriptTag({ content: axe.source })
  const results = await page.evaluate(() => (window as unknown as { axe: typeof axe }).axe.run({
    runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] },
  }))
  expect(results.violations.map(({ id, nodes }) => ({ id, targets: nodes.map((node) => node.target) }))).toEqual([])
})
