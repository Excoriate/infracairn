import { createHash } from "node:crypto"
import { expect, test } from "@playwright/test"
import type { Page } from "@playwright/test"
import axe from "axe-core"
import type { Identity } from "../src/model"
import type { ProviderProjection, ProjectionSummary, SchemaComparison } from "../src/provider-schema-model"
import { admin, archiveDigest, candidateID, firstID, latestID, packages, previous, privatePackage, release, staged } from "./data"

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

test("the release trail only compares modules and links two exact versions", async ({ page }) => {
  await fixture(page)
  await page.goto("/?kind=module&q=network")
  const trail = page.getByRole("complementary", { name: "Release trail" })
  const link = trail.getByRole("link", { name: "Compare from 2.2.0" })
  await expect(link).toHaveAttribute("href", `/releases/${latestID}?tab=compare&before=${firstID}`)
  await link.press("Enter")
  await expect(page.getByLabel("Baseline", { exact: true })).toHaveValue(firstID)

  const providerHistory: string[] = []
  page.on("request", (request) => {
    const url = new URL(request.url())
    if (url.pathname === "/api/v1/releases" && url.searchParams.get("kind") === "provider") providerHistory.push(url.href)
  })
  await page.goto("/?kind=provider")
  await expect(trail.getByRole("link", { name: "Current release 1.0.0" })).toBeVisible()
  await expect(trail.getByRole("link", { name: /Compare from/ })).toHaveCount(0)
  expect(providerHistory).toEqual([])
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

const documentation = {
  schema_version: 1,
  module_subdir: "modules/network",
  readme: { path: "README.md", format: "markdown", text: "The root README", truncated: false },
  changelog: { path: "CHANGELOG.md", format: "markdown", truncated: false, text: [
    "## Version 2.3.0", "", "Default endpoints now support IPv6.", "",
    "[Try the basic example](examples/basic/README.md)", "", "[Root overview](./README.md)", "",
    "[Unindexed configuration](main.tf)", "", "[Escaped outside the module](../examples/basic/README.md)", "",
    "![Remote badge](https://fixture.invalid/module-badge.png)", "", "<script>window.moduleDocsExecuted = true</script>",
  ].join("\n") },
  files: ["main.tf", "CHANGELOG.md", "README.md"],
  examples: [
    { path: "examples/basic", has_configuration: true, files: ["examples/basic/README.md", "examples/basic/main.tf"], files_truncated: true,
      readme: { path: "examples/basic/README.md", format: "markdown", truncated: true, text: "# Basic network\n\nConfigure the default inputs.\n\n[Release changes](../../CHANGELOG.md)" } },
    { path: "examples/advanced/regional_private_ingress_with_a_deliberately_long_archive_folder_name", has_configuration: false, files: [], files_truncated: false },
  ],
  submodules: [
    { path: "modules/private-route", has_configuration: true, files: ["modules/private-route/main.tf"], files_truncated: false,
      readme: { path: "modules/private-route/README.txt", format: "text", truncated: false, text: "A private route.\n<script>plain text example</script>" } },
  ],
  coverage: { examples_truncated: true, submodules_truncated: false, files_truncated: false, text_omitted: true },
}

test("module documentation keeps archive links and focus on the exact release", async ({ page }) => {
  const outbound: string[] = []
  await fixture(page, { media: outbound })
  await page.route(`**/api/v1/releases/${latestID}/documentation`, (route) => route.fulfill({ json: { release_id: latestID, archive_sha256: archiveDigest, documentation } }))
  await page.setViewportSize({ width: 320, height: 812 })
  await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
  await page.goto(`/releases/${latestID}`)
  await expect(page.getByText(/Build a private network boundary/)).toBeVisible()
  const tabs = page.getByRole("navigation", { name: "Release sections" })
  await expect(tabs.getByRole("link", { name: "Contract", exact: true })).toBeVisible()
  await expect(tabs.getByRole("link", { name: "Compare", exact: true })).toBeVisible()
  await tabs.getByRole("link", { name: "Documentation" }).press("Enter")
  await expect(page.getByText("Default endpoints now support IPv6.")).toBeVisible()
  await expect(page.getByText("The archive contains text that the index could not preview.")).toBeVisible()
  await expect(page.getByRole("link", { name: "Remote badge" })).toBeVisible()
  await expect(page.getByRole("link", { name: "Root overview" })).toHaveAttribute("href", `/releases/${latestID}`)
  await expect(page.getByRole("link", { name: "Unindexed configuration" })).toHaveCount(0)
  await expect(page.getByRole("link", { name: "Escaped outside the module" })).toHaveCount(0)
  expect(await page.evaluate(() => (window as Window & { moduleDocsExecuted?: boolean }).moduleDocsExecuted)).toBeUndefined()
  await page.getByRole("link", { name: "Try the basic example" }).press("Enter")
  const heading = page.getByRole("heading", { name: "examples/basic", exact: true })
  await expect(heading).toBeFocused()
  await expect(page).toHaveURL(new RegExp(`/releases/${latestID}\\?tab=documentation&view=examples&path=examples%2Fbasic$`))
  await expect(page.getByText("Only the beginning of this file was indexed.")).toBeVisible()
  await expect(page.getByText(/This list may omit other entries/)).toBeVisible()
  await page.getByText("Indexed files", { exact: true }).press("Enter")
  await expect(page.getByText("examples/basic/main.tf", { exact: true })).toBeVisible()
  await expect(page.getByText(/reached its file limit/)).toBeVisible()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320)
  await page.reload()
  await expect(heading).toBeFocused()
  const row = page.getByRole("list", { name: "Examples inventory" }).getByRole("link", { name: /examples\/basic/ })
  await expect(row).toHaveAttribute("aria-current", "true")
  await page.getByRole("link", { name: "All examples" }).press("Enter")
  await expect(row).toBeFocused()
  await row.press("Enter")
  await page.goBack()
  await expect(row).toBeFocused()
  await page.getByRole("link", { name: "Submodules", exact: true }).press("Enter")
  await page.getByRole("link", { name: /modules\/private-route/ }).press("Enter")
  await expect(page.getByText(/<script>plain text example<\/script>/)).toBeVisible()
  expect(outbound).toEqual([])
  await page.addScriptTag({ content: axe.source })
  const violations = await page.evaluate(async () => (await (window as unknown as { axe: typeof axe }).axe.run({
    runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] },
  })).violations.map(({ id }) => id))
  expect(violations).toEqual([])
})

test("module documentation retries a failed request and keeps prior-version gaps scoped", async ({ page }) => {
  await fixture(page)
  let storageAvailable = false
  await page.route(`**/api/v1/releases/${latestID}/documentation`, (route) => {
    return storageAvailable ? route.fulfill({ json: { release_id: latestID, archive_sha256: archiveDigest, documentation } })
      : route.fulfill({ status: 503, json: { code: "unavailable", message: "Archive storage unavailable." } })
  })
  let exactDigest = false
  await page.route(`**/api/v1/releases/${firstID}/documentation`, (route) => {
    return route.fulfill({ json: { release_id: firstID, archive_sha256: exactDigest ? archiveDigest : "0".repeat(64),
      documentation: { ...documentation, changelog: null, examples: [], submodules: [], coverage: { ...documentation.coverage, examples_truncated: false } } } })
  })
  await page.goto(`/releases/${latestID}?tab=documentation&view=examples&path=examples%2Fbasic`)
  await expect(page.getByText("Archive storage unavailable.")).toBeVisible()
  storageAvailable = true
  await page.getByRole("button", { name: "Try again" }).press("Enter")
  await expect(page.getByRole("heading", { name: "examples/basic", exact: true })).toBeVisible()
  await page.getByLabel("Version", { exact: true }).selectOption(firstID)
  await expect(page).toHaveURL(new RegExp(`/releases/${firstID}\\?tab=documentation&view=examples&path=examples%2Fbasic$`))
  await expect(page.getByRole("heading", { name: "Archive documentation could not be verified" })).toBeVisible()
  await expect(page.getByText("Configure the default inputs.")).toHaveCount(0)
  exactDigest = true
  await page.getByRole("button", { name: "Check again" }).press("Enter")
  await expect(page.getByRole("heading", { name: "Path unavailable in this archive index" })).toBeVisible()
  await page.getByRole("link", { name: "All examples" }).press("Enter")
  await expect(page.getByRole("heading", { name: "No examples indexed" })).toBeVisible()
  await page.getByRole("link", { name: "Changelog", exact: true }).press("Enter")
  await expect(page.getByRole("heading", { name: "No changelog indexed" })).toBeVisible()
})

test("promotion refusal explains scoped profile reasons and retains legacy fallback", async ({ page }) => {
  await fixture(page, { user: admin })
  let includeProfiles = true
  await page.route(`**/api/v1/releases/${candidateID}/promote`, (route) => route.fulfill({ status: 422, json: includeProfiles ? {
    code: "evidence_required", message: "Resolve the listed compatibility profiles before promotion.", profiles: [
      { profile: "bootstrap", reason: "unobserved" }, { profile: "compute", reason: "expired" },
      { profile: "identity", reason: "artifact_mismatch" }, { profile: "payments", reason: "observed_failure" },
      { profile: "network", reason: "inconclusive" }, { profile: "storage", reason: "policy_mismatch" },
      { profile: "future", reason: "a_future_reason" },
    ],
  } : { code: "evidence_required", message: "Required evidence is absent, invalid or expired." } }))
  await page.goto(`/releases/${candidateID}`)
  await page.getByText("Manage this release", { exact: true }).press("Enter")
  await page.getByLabel("Audit reason").fill("Review this candidate")
  await page.getByRole("checkbox", { name: /Apply this decision/ }).check()
  await page.getByRole("button", { name: "Apply decision" }).press("Enter")
  const profiles = page.getByRole("list", { name: "Blocking compatibility profiles" })
  await expect(profiles.getByRole("listitem")).toHaveCount(7)
  for (const [profile, expected] of [
    ["bootstrap", "No matching run has been recorded."], ["compute", "Recorded evidence has expired."],
    ["identity", "Recorded evidence is for a different artifact."], ["payments", "The recorded run failed."],
    ["network", "The recorded run was inconclusive."], ["storage", "Recorded evidence does not meet the namespace policy."],
    ["future", "Required evidence remains unresolved."],
  ]) await expect(profiles.getByRole("listitem").filter({ hasText: profile })).toContainText(expected)
  await expect(page.getByText("Decision recorded.", { exact: true })).toHaveCount(0)
  includeProfiles = false
  await page.getByRole("button", { name: "Apply decision" }).press("Enter")
  await expect(page.getByRole("alert")).toContainText("Required evidence is absent, invalid or expired.")
  await expect(profiles).toHaveCount(0)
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

const attestationID = "0".repeat(64)
const attestation = {
  id: attestationID, release_id: latestID, namespace: "platform", archive_sha256: archiveDigest, format: "cyclonedx",
  specification_version: "1.6", document_sha256: "1".repeat(64), key_id: "release-ci", status: "publisher-submitted",
  signer_key_sha256: "2".repeat(64), observed_at: "2026-03-20T14:00:00Z", actor: "platform-release",
}
const deployment = {
  report: {
    profile: "consumer-private-east", target: "linux_amd64", engine: "opentofu", engine_version: "1.10.3", workflow: "directory/observe",
    observed_at: "2026-03-20T14:00:00Z", result: "deployed", signature: "raw-signature-is-not-rendered",
    release: { release_id: latestID, archive_sha256: archiveDigest, manifest_sha256: release.manifest_sha256 },
  },
  accepted_at: "2026-03-20T14:01:00Z", retain_until: "2026-05-20T14:00:00Z", statement_sha256: "3".repeat(64), signer_sha256: "4".repeat(64),
}

test("release attestations use metadata-only links, exact archive binding, and keyboard focus", async ({ page }) => {
  await fixture(page)
  await page.setViewportSize({ width: 320, height: 812 })
  const requested: string[] = []
  page.on("request", (req) => {
    const path = new URL(req.url()).pathname
    if (path.includes("attestations") || path.endsWith("/deployments")) requested.push(path)
  })
  await page.route(`**/api/v1/releases/${latestID}/attestations`, (route) => route.fulfill({ json: { attestations: [
    attestation, { ...attestation, id: "9".repeat(64), archive_sha256: "9".repeat(64), key_id: "mismatch-should-stay-hidden" },
  ] } }))
  await page.goto(`/releases/${latestID}?tab=evidence`)
  await expect(page.getByRole("heading", { name: "Compatibility evidence" })).toBeVisible()
  const panel = page.getByRole("region", { name: "Artifact attestations" })
  const disclosure = panel.locator("summary").filter({ hasText: "CycloneDX SBOM" })
  await disclosure.press("Enter")
  await expect(disclosure).toBeFocused()
  await expect(panel.getByText("Publisher submitted", { exact: true })).toBeVisible()
  await expect(panel.getByText("release-ci", { exact: true })).toBeVisible()
  await expect(panel.getByText(/could not be matched/)).toBeVisible()
  await expect(panel.getByText("mismatch-should-stay-hidden", { exact: true })).toHaveCount(0)
  await expect(panel.getByRole("textbox", { name: "Retrieve CycloneDX SBOM · Module archive" })).toHaveValue(`infracairn attest show ${latestID} ${attestationID}`)
  await panel.getByRole("link", { name: "Link to this attestation" }).press("Enter")
  await expect(page).toHaveURL(new RegExp(`attestation=${attestationID}$`))
  await page.reload()
  await expect(disclosure).toBeFocused()
  await expect(panel.getByText("release-ci", { exact: true })).toBeVisible()
  await expect(page.getByRole("heading", { name: "Deployment observations" })).toHaveCount(0)
  expect(requested.length).toBeGreaterThan(0)
  expect(requested.every((path) => path === `/api/v1/releases/${latestID}/attestations`)).toBe(true)
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320)
})

test("deployment observations remain private and disappear after signing out", async ({ page }) => {
  await fixture(page, { user: { actor: "scoped-approver", roles: ["approver"], namespaces: ["platform"] } })
  const calls: string[] = []
  await page.route(`**/api/v1/releases/*/deployments`, (route) => {
    calls.push(new URL(route.request().url()).pathname)
    return route.fulfill({ json: { deployments: [deployment, { ...deployment, statement_sha256: "5".repeat(64), report: {
      ...deployment.report, profile: "mismatch-should-stay-hidden", release: { ...deployment.report.release, manifest_sha256: "0".repeat(64) },
    } }] } })
  })
  await page.goto(`/releases/${latestID}?tab=evidence`)
  const panel = page.getByRole("region", { name: "Deployment observations" })
  const disclosure = panel.locator("summary").filter({ hasText: "consumer-private-east" })
  await disclosure.press("Enter")
  await expect(disclosure).toBeFocused()
  await expect(panel.getByText("Deployment reported", { exact: true })).toBeVisible()
  await expect(panel.getByText("directory/observe", { exact: true })).toBeVisible()
  await expect(panel.getByText("Retained until", { exact: true })).toBeVisible()
  await expect(panel.getByText(/could not be matched/)).toBeVisible()
  await expect(panel.getByText("mismatch-should-stay-hidden", { exact: true })).toHaveCount(0)
  await expect(panel.getByText("raw-signature-is-not-rendered", { exact: true })).toHaveCount(0)
  await expect(page.getByText("Passed", { exact: true })).toHaveCount(0)
  await page.getByRole("button", { name: "Account", exact: true }).press("Enter")
  await page.getByRole("button", { name: "Sign out", exact: true }).press("Enter")
  await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeVisible()
  await expect(panel).toHaveCount(0)
  expect(calls.length).toBeGreaterThan(0)
  expect(calls.every((path) => path === `/api/v1/releases/${latestID}/deployments`)).toBe(true)
})

for (const viewer of [
  { role: "namespace_admin", namespace: "platform", permitted: true },
  { role: "deployment_reporter", namespace: "platform", permitted: true },
  { role: "deployment_reporter", namespace: "restricted", permitted: false },
  { role: "publisher", namespace: "platform", permitted: false },
  { role: "reader", namespace: "platform", permitted: false },
] as const) test(`deployment observations respect ${viewer.role} scope ${viewer.namespace}`, async ({ page }) => {
  await fixture(page, { user: { actor: "fixture-scope", roles: [viewer.role], namespaces: [viewer.namespace] } })
  let fetched = false
  await page.route(`**/api/v1/releases/${latestID}/deployments`, (route) => {
    fetched = true
    return route.fulfill({ json: { deployments: [deployment] } })
  })
  const identity = page.waitForResponse((response) => response.url().endsWith("/api/v1/whoami"))
  await page.goto(`/releases/${latestID}`)
  await identity
  await expect(page.getByRole("button", { name: "Account", exact: true })).toBeVisible()
  const attestationRead = page.waitForResponse((response) => response.url().endsWith(`/releases/${latestID}/attestations`))
  await page.getByRole("navigation", { name: "Release sections" }).getByRole("link", { name: "Evidence", exact: true }).press("Enter")
  await attestationRead
  await expect(page.getByRole("heading", { name: "Compatibility evidence" })).toBeVisible()
  await expect(page.getByRole("heading", { name: "Deployment observations" })).toHaveCount(viewer.permitted ? 1 : 0)
  expect(fetched).toBe(viewer.permitted)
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

const schemaID = "7".repeat(64)
const schemaBaselineID = "8".repeat(64)
const schemaProvider = "registry.opentofu.org/atlas/edge"
const schemaContext = "os=linux&arch=amd64&engine=terraform&engine_version=1.11.4"
const schemaSummary: ProjectionSummary = {
  release_id: schemaID, source: schemaProvider, os: "linux", arch: "amd64", engine: "terraform",
  engine_version: "1.11.4", format_version: "1.0", archive_sha256: "c".repeat(64), schema_sha256: "d".repeat(64),
}
const tofuSummary: ProjectionSummary = { ...schemaSummary, engine: "opentofu", engine_version: "1.10.3", schema_sha256: "e".repeat(64) }
const edgeProjection: ProviderProjection = {
  ...schemaSummary,
  version: "2.0.0",
  provider: { block: {} },
  resource_schemas: {
    edge_gateway: { version: 3, block: {
      description: "Configure a gateway endpoint.",
      attributes: {
        routing_domain: { type: { kind: "string" }, required: true },
        authentication: { nested_type: { nesting_mode: "single", attributes: {
          access_key: { type: { kind: "string" }, required: true, sensitive: true, write_only: true, description: "Token supplied by the caller." },
        } }, optional: true },
      },
      block_types: { endpoint: { nesting_mode: "list", min_items: 1, max_items: 4, block: { attributes: { ipv6_cidr: { type: { kind: "string" }, optional: true } } } } },
    } },
    edge_network: { block: { attributes: { name: { type: { kind: "string" }, required: true } } } },
  },
  data_source_schemas: {},
  ephemeral_resource_schemas: null,
  unprojected_sections: ["functions"],
}

async function providerSchemaFixture(page: Page, options: { schemas?: ProjectionSummary[]; documents?: ProviderProjection[]; calls?: URL[] } = {}) {
  await fixture(page)
  const address = { kind: "mirror" as const, origin: "registry.opentofu.org", namespace: "atlas", name: "edge" }
  const latest = { ...release, id: schemaID, manifest: { ...address, version: "2.0.0", title: "Edge provider" } }
  const prior = { ...latest, id: schemaBaselineID, manifest: { ...latest.manifest, version: "1.7.0" } }
  await page.route(/\/api\/v1\/releases\?/, (route) => route.fulfill({ json: { releases: [latest, prior] } }))
  await page.route(`**/api/v1/releases/${schemaID}`, (route) => route.fulfill({ json: latest }))
  await page.route(`**/api/v1/releases/${schemaBaselineID}`, (route) => route.fulfill({ json: prior }))
  await page.route(new RegExp(`/api/v1/releases/${schemaID}/provider-schema(?:\\?|$)`), (route) => {
    const url = new URL(route.request().url())
    options.calls?.push(url)
    const current = ["os", "arch", "engine", "engine_version"] as const
    const found = (options.documents ?? [edgeProjection]).filter((document) => current.every((key) => url.searchParams.get(key) === document[key]))
    return route.fulfill({ json: { schemas: url.search ? found : options.schemas ?? [schemaSummary, tofuSummary] } })
  })
  await page.route(`**/api/v1/releases/${schemaBaselineID}/provider-schema`, (route) => route.fulfill({ json: { schemas: [] } }))
}

test("provider schema scopes a searchable nested declaration and keeps an exact deep link", async ({ page }) => {
  const calls: URL[] = []
  await providerSchemaFixture(page, { calls })
  await page.setViewportSize({ width: 320, height: 812 })
  await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" })
  await page.goto(`/releases/${schemaID}`)
  await page.getByRole("link", { name: "Schema", exact: true }).press("Enter")
  await expect(page.getByRole("heading", { name: "Provider schema", exact: true })).toBeVisible()
  await expect(page.getByLabel("Schema context")).toHaveValue("linux/amd64/terraform/1.11.4")
  await page.getByText("Projection provenance", { exact: true }).press("Enter")
  await expect(page.getByText("c".repeat(64), { exact: true })).toBeVisible()
  await expect(page.locator(".schema-provenance dd code").filter({ hasText: "linux/amd64 · Terraform 1.11.4" })).toBeVisible()
  const search = page.getByRole("searchbox", { name: "Find a declaration or field" })
  await search.fill("authentication.access_key")
  await search.press("Enter")
  const listing = page.getByRole("list", { name: "Matching declarations" })
  const result = listing.getByRole("link", { name: /edge_gateway/ })
  await expect(listing.getByRole("listitem")).toHaveCount(1)
  await result.press("Enter")
  await expect(page.getByRole("heading", { name: "edge_gateway", exact: true })).toBeFocused()
  await expect(page).toHaveURL(/symbol=resource_schemas%3Aedge_gateway/)
  await page.reload()
  await expect(search).toHaveValue("authentication.access_key")
  await expect(result).toHaveAttribute("aria-current", "true")
  await page.locator("summary").filter({ hasText: "authentication" }).press("Enter")
  await page.locator("summary").filter({ hasText: "access_key" }).press("Enter")
  await expect(page.getByText("Marked sensitive", { exact: true })).toBeVisible()
  await expect(page.getByText("Write-only", { exact: true })).toBeVisible()
  await expect(page.getByText("Token supplied by the caller.")).toBeVisible()
  await page.locator("summary").filter({ hasText: "endpoint" }).press("Enter")
  await expect(page.getByText("Minimum items", { exact: false })).toBeVisible()
  await expect(page.getByText("ipv6_cidr", { exact: true })).toBeVisible()
  await expect(page.getByText(/Unreported sections.*Ephemeral resources/)).toBeVisible()
  expect(calls.some((url) => !url.search)).toBeTruthy()
  expect(calls.some((url) => url.searchParams.toString() === schemaContext)).toBeTruthy()
  expect(calls.every((url) => !url.search || url.searchParams.toString() === schemaContext)).toBeTruthy()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320)
  await page.addScriptTag({ content: axe.source })
  const violations = await page.evaluate(async () => (await (window as unknown as { axe: typeof axe }).axe.run({
    runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] },
  })).violations.map(({ id }) => id))
  expect(violations).toEqual([])
})

test("provider schema separates absent, known-empty, and context unavailable documents", async ({ page }) => {
  await providerSchemaFixture(page)
  await page.goto(`/releases/${schemaID}?tab=schema&${schemaContext}`)
  const kind = page.getByLabel("Declaration kind")
  await kind.selectOption("data_source_schemas")
  await expect(page.getByRole("heading", { name: "No declarations in this section" })).toBeVisible()
  await kind.selectOption("ephemeral_resource_schemas")
  await expect(page.getByRole("heading", { name: "Section unreported", exact: true })).toBeVisible()
  await page.getByLabel("Schema context").selectOption("linux/amd64/opentofu/1.10.3")
  await expect(page.getByRole("heading", { name: "Selected schema document unavailable" })).toBeVisible()
  await page.goto(`/releases/${schemaID}?tab=schema&os=darwin&arch=arm64&engine=opentofu&engine_version=1.10.3`)
  await expect(page.getByRole("heading", { name: "Requested schema context unavailable" })).toBeVisible()
  await page.goto(`/releases/${schemaBaselineID}?tab=schema`)
  await expect(page.getByRole("heading", { name: "No provider schema recorded" })).toBeVisible()
})

test("provider comparison preserves exact pair and engine scope without silently substituting missing evidence", async ({ page }) => {
  const calls: URL[] = []
  await providerSchemaFixture(page)
  await page.route(/\/api\/v1\/provider-schema\/compare\?/, (route) => {
    const url = new URL(route.request().url())
    calls.push(url)
    if (url.searchParams.get("engine") === "opentofu") return route.fulfill({ status: 404, json: { code: "not_found" } })
    const comparison: SchemaComparison = {
      ...schemaSummary, before_release_id: schemaBaselineID, after_release_id: schemaID,
      changes: [{ path: "/resource_schemas/edge_gateway/block/attributes/routing_domain", kind: "attribute_added", severity: "breaking", message: "A required attribute was added." }],
      unknown_sections: ["/ephemeral_resource_schemas"], truncated: false,
    }
    return route.fulfill({ json: comparison })
  })
  await page.goto(`/releases/${schemaID}?tab=schema&view=compare`)
  await expect(page.getByText("1 schema change reported", { exact: true })).toBeVisible()
  await expect(page.getByText("Breaking", { exact: true })).toBeVisible()
  await expect(page.getByText("/ephemeral_resource_schemas", { exact: true })).toBeVisible()
  await expect(page.getByLabel("Baseline version")).toHaveValue(schemaBaselineID)
  const shared = new URL(page.url())
  expect(shared.searchParams.get("before")).toBe(schemaBaselineID)
  expect(shared.searchParams.get("engine_version")).toBe("1.11.4")
  expect(calls[0]?.searchParams.get("after")).toBe(schemaID)
  expect(calls[0]?.searchParams.get("before")).toBe(schemaBaselineID)
  await page.reload()
  await expect(page.getByText("A required attribute was added.", { exact: true })).toBeVisible()
  await page.getByLabel("Schema context").selectOption("linux/amd64/opentofu/1.10.3")
  await expect(page.getByRole("heading", { name: "Matching provider schemas unavailable" })).toBeVisible()
  await expect(page.getByText("A required attribute was added.", { exact: true })).toHaveCount(0)
  expect(calls.at(-1)?.searchParams.get("engine_version")).toBe("1.10.3")
})

test("provider schema limits rendered declarations and verifies the returned archive binding", async ({ page }) => {
  const broad = Object.fromEntries(Array.from({ length: 85 }, (_, i) => [`edge_item_${String(i).padStart(3, "0")}`, { block: {} }]))
  await providerSchemaFixture(page, { documents: [{ ...edgeProjection, resource_schemas: broad }, { ...edgeProjection, ...tofuSummary, archive_sha256: "0".repeat(64) }] })
  await page.goto(`/releases/${schemaID}?tab=schema&${schemaContext}&kind=resource_schemas`)
  const symbols = page.getByRole("list", { name: "Matching declarations" })
  await expect(symbols.getByRole("listitem")).toHaveCount(40)
  await page.getByRole("button", { name: "Show more declarations" }).press("Enter")
  await expect(symbols.getByRole("listitem")).toHaveCount(80)
  await page.getByLabel("Schema context").selectOption("linux/amd64/opentofu/1.10.3")
  await expect(page.getByRole("heading", { name: "Selected schema document unavailable" })).toBeVisible()
  await expect(symbols).toHaveCount(0)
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

const originIntent = {
  id: "random-linux",
  address: { kind: "mirror", origin: "registry.opentofu.org", namespace: "hashicorp", name: "random" },
  version: "3.7.2",
  platforms: [{ os: "linux", arch: "amd64" }],
  suppressed: false,
}

test("scoped mirror sync reconciles an unknown outcome before another mutation", async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 812 })
  await fixture(page, { user: { actor: "mirror-publisher", roles: ["publisher"], namespaces: ["hashicorp"], mirror_sync: true } })
  let posted = 0
  let checked = 0
  await page.route("**/api/v1/mirror-intents", (route) => route.fulfill({ json: { intents: [originIntent] } }))
  await page.route("**/api/v1/mirror-intents/random-linux", (route) => {
    checked += 1
    return checked === 2 ? route.abort() : route.fulfill({ json: { intent: originIntent } })
  })
  await page.route("**/api/v1/mirror-intents/random-linux/sync", (route) => {
    expect(route.request().method()).toBe("POST")
    expect(route.request().postData()).toBeNull()
    posted += 1
    return posted === 1 ? route.abort() : route.fulfill({ status: 201, json: {
      created: true, release: { id: mirrorID, manifest_sha256: "f".repeat(64), state: "candidate" },
    } })
  })
  await page.goto("/")
  await page.getByRole("link", { name: "Operations", exact: true }).press("Enter")
  await expect(page.getByRole("heading", { name: "Dependency status" })).toHaveCount(0)
  await page.getByRole("link", { name: /registry\.opentofu\.org\/hashicorp\/random 3\.7\.2/ }).press("Enter")
  await expect(page).toHaveURL(/record=random-linux$/)
  await expect(page.getByRole("heading", { name: "registry.opentofu.org/hashicorp/random" })).toBeFocused()
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(375)
  await expect(page.getByText("No release recorded", { exact: true })).toBeVisible()
  await expect(page.getByText("linux/amd64", { exact: true })).toBeVisible()
  const review = page.getByRole("button", { name: "Review sync" })
  const confirm = page.getByRole("button", { name: "Confirm sync", exact: true })
  const check = page.getByRole("button", { name: "Check registry state" })
  await review.press("Enter")
  await expect(confirm).toBeFocused()
  await page.getByRole("button", { name: "Cancel", exact: true }).press("Enter")
  await expect(review).toBeFocused()
  expect(posted).toBe(0)
  await review.press("Enter")
  await confirm.press("Enter")
  await expect(page.getByText(/Sync completion is unconfirmed/)).toBeVisible()
  await expect(check).toBeFocused()
  await expect(review).toHaveCount(0)
  await check.press("Enter")
  await expect(page.getByText(/did not return the intent status/)).toBeVisible()
  await expect(review).toHaveCount(0)
  await check.press("Enter")
  await expect(page.getByText(/No staged release is currently recorded/)).toBeVisible()
  expect(posted).toBe(1)
  await review.press("Enter")
  await confirm.press("Enter")
  await expect(page.getByText("Candidate staged", { exact: true })).toBeVisible()
  await expect(page.getByRole("link", { name: "Open release", exact: true })).toHaveAttribute("href", `/releases/${mirrorID}`)
  expect(posted).toBe(2)
})

test("mirror policy suppression and an existing release remain separate states", async ({ page }) => {
  await fixture(page, { user: { ...admin, mirror_sync: true } })
  const release = { id: mirrorID, manifest_sha256: "f".repeat(64), state: "active" }
  let suppressed = false
  let posts = 0
  await page.route("**/api/v1/mirror-intents/random-linux", (route) => route.fulfill({ json: { intent: { ...originIntent, release, suppressed } } }))
  await page.route("**/api/v1/mirror-intents/random-linux/sync", (route) => {
    posts += 1
    return route.fulfill({ json: { created: false, release } })
  })
  await page.goto("/operate?view=mirrors&record=random-linux")
  await page.getByRole("button", { name: "Review sync" }).click()
  await page.getByRole("button", { name: "Confirm sync", exact: true }).click()
  await expect(page.getByText("The registry returned an existing release record.")).toBeVisible()
  await expect(page.getByText("Active release", { exact: true })).toBeVisible()
  suppressed = true
  await page.getByRole("button", { name: "Check registry state" }).click()
  await expect(page.getByText("Suppressed by policy", { exact: true })).toBeVisible()
  await expect(page.getByText("Active release", { exact: true })).toBeVisible()
  await expect(page.getByRole("button", { name: "Review sync" })).toHaveCount(0)
  expect(posts).toBe(1)
})

test("operator reads source delivery records and reports lease expiry apart from dependency health", async ({ page }) => {
  await fixture(page, { user: { ...admin, vcs: true, recovery: true } })
  const job = {
    id: "job-42", delivery: "evt-15", namespace: "platform", tag: "network/v1.4.0", version: "1.4.0", observed_sha: "a".repeat(40),
    commit: "b".repeat(40), state: "staged", attempt: 2, enqueued_at_ms: 1780502400000, release_id: candidateID,
  }
  const lease = { mode: "sealed", scope: "platform", origin: "registry.example.test", epoch: 8, cutoff: "2026-06-03T16:00:00Z", expires_at: "2026-06-03T17:00:00Z" }
  await page.route("**/api/v1/vcs/jobs", (route) => route.fulfill({ json: { jobs: [job] } }))
  await page.route("**/api/v1/vcs/jobs/job-42", (route) => route.fulfill({ json: job }))
  await page.route("**/api/v1/recovery", (route) => route.fulfill({ json: { ...lease, state: "lease_invalid" } }))
  await page.route("**/api/v1/status", (route) => route.fulfill({ status: 503, json: { code: "recovery_lease_invalid", message: "The recovery policy lease is outside its validity window." } }))
  await page.goto("/operate")
  await expect(page.getByText(/policy lease is outside/)).toBeVisible()
  await expect(page.getByText("Catalog database", { exact: true })).toHaveCount(0)
  const areas = page.getByRole("navigation", { name: "Operations sections" })
  await areas.getByRole("link", { name: "Source deliveries" }).press("Enter")
  await page.getByRole("link", { name: "platform / network/v1.4.0" }).press("Enter")
  await expect(page).toHaveURL(/record=job-42$/)
  await expect(page.getByRole("heading", { name: "platform / network/v1.4.0" })).toBeFocused()
  await expect(page.getByText("Candidate staged", { exact: true })).toBeVisible()
  await expect(page.getByText("evt-15", { exact: true })).toBeVisible()
  await expect(page.getByText("b".repeat(40), { exact: true })).toBeVisible()
  await expect(page.getByRole("link", { name: "Open release", exact: true })).toHaveAttribute("href", `/releases/${candidateID}`)
  await areas.getByRole("link", { name: "Recovery", exact: true }).press("Enter")
  await expect(page.getByText("Recovery lease invalid", { exact: true })).toBeVisible()
  await expect(page.getByText("Sealed", { exact: true })).toBeVisible()
  await expect(page.getByText("Snapshot cutoff", { exact: true })).toBeVisible()
  await expect(page.getByText("Lease expiry", { exact: true })).toBeVisible()
})

test("direct operator routes conceal services a reader cannot access", async ({ page }) => {
  await fixture(page, { user: { actor: "reader", roles: ["reader"], namespaces: ["platform"], recovery: true, mirror_sync: true, vcs: true } })
  const requested: string[] = []
  page.on("request", (req) => {
    const path = new URL(req.url()).pathname
    if (/^\/api\/v1\/(vcs\/jobs|mirror-intents|recovery)(\b|\/)/.test(path)) requested.push(path)
  })
  await page.goto("/operate?view=deliveries&record=job-42")
  await expect(page.getByRole("heading", { name: "Operator access is required" })).toBeVisible()
  await expect(page.getByRole("link", { name: "Operations", exact: true })).toHaveCount(0)
  expect(requested).toEqual([])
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
