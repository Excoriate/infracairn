import { createRequire } from "node:module"
import { access, copyFile, mkdir, mkdtemp, rm } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join } from "node:path"

const require = createRequire(new URL("../web/package.json", import.meta.url))
const { chromium, expect } = require("@playwright/test")

const url = new URL(process.env.INFRACAIRN_DEMO_URL ?? "")
const releases = JSON.parse(process.env.INFRACAIRN_DEMO_RELEASES ?? "{}")
const output = process.argv[2]
if (url.protocol !== "http:" || url.hostname !== "127.0.0.1" || !url.port || !output) {
  throw new Error("Run the capture through demo/run.py with a loopback fixture.")
}

const network = releases["atlas/network@1.4.0"]
const compatible = releases["atlas/network@1.3.2"]
const baseline = releases["atlas/network@1.3.1"]
if (![network, compatible, baseline].every((id) => /^[a-f0-9]{64}$/.test(id ?? ""))) {
  throw new Error("The demo must publish the three expected network releases.")
}

const macChrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
const systemChrome = process.env.CHROME_PATH ||
  (process.platform === "darwin" && await access(macChrome).then(() => true, () => false) ? macChrome : undefined)
const temporary = await mkdtemp(join(tmpdir(), "infracairn-media-"))
const shots = ["catalog.png", "compare.png", "mobile-contract.png"]
const border = []
const pageErrors = []
let browser

async function pageFor(options) {
  const context = await browser.newContext({
    locale: "en-US",
    timezoneId: "UTC",
    colorScheme: "light",
    ...options,
  })
  await context.route("**/*", (request) => {
    const target = new URL(request.request().url())
    if (target.origin === url.origin) return request.continue()
    border.push(target.origin)
    return request.abort()
  })
  const page = await context.newPage()
  page.on("pageerror", () => pageErrors.push("Unhandled page error"))
  return { context, page }
}

const packageList = (page) => page.getByRole("list", { name: "Packages", exact: true })
const versionSelect = (page) => page.getByLabel("Version", { exact: true })
const releaseTab = (page, name) => page.getByRole("navigation", { name: "Release sections" }).getByRole("link", { name, exact: true })

async function openCatalog(page) {
  await page.goto(url.href)
  await expect(page.getByRole("heading", { name: "Registry catalog" })).toBeVisible()
  await expect(packageList(page).getByRole("listitem")).toHaveCount(4)
}

async function openNetwork(page) {
  await packageList(page).getByRole("link", { name: /atlas\/network\/aws/ }).click()
  await expect(page.getByRole("heading", { name: "Network foundation", exact: true, level: 1 })).toBeVisible()
  await expect(versionSelect(page)).toHaveValue(network)
}

async function openBreakingComparison(page) {
  await releaseTab(page, "Compare").click()
  await expect(page.getByRole("heading", { name: "Compare releases" })).toBeVisible()
  await expect(page.getByText("potentially breaking", { exact: false })).toBeVisible()
  await openChange(page, "subnet.routing_domain", "required string")
}

async function openChange(page, subject, expectedDeclaration) {
  const finding = page.locator("summary").filter({ hasText: subject })
  await expect(finding).toHaveCount(1)
  await finding.click()
  const details = finding.locator("..")
  await expect(details).toHaveAttribute("open", "")
  await expect(details.getByText("Absent", { exact: true })).toBeVisible()
  const declaration = details.getByText(expectedDeclaration, { exact: true })
  await expect(declaration).toBeVisible()
  await declaration.scrollIntoViewIfNeeded()
  await expect(declaration).toBeInViewport()
}

try {
  browser = await chromium.launch({ executablePath: systemChrome })
  const viewport = { width: 1440, height: 900 }

  const still = await pageFor({ viewport, reducedMotion: "reduce" })
  try {
    await openCatalog(still.page)
    await still.page.screenshot({ path: join(temporary, "catalog.png"), animations: "disabled" })
    await openNetwork(still.page)
    await openBreakingComparison(still.page)
    await still.page.screenshot({ path: join(temporary, "compare.png"), animations: "disabled" })
  } finally {
    await still.context.close()
  }

  const mobile = await pageFor({ viewport: { width: 390, height: 795 }, isMobile: true, deviceScaleFactor: 2, colorScheme: "dark", reducedMotion: "reduce" })
  try {
    await openCatalog(mobile.page)
    await openNetwork(mobile.page)
    await releaseTab(mobile.page, "Contract").click()
    await expect(mobile.page.getByRole("heading", { name: "Module contract" })).toBeVisible()
    await mobile.page.locator("summary").filter({ has: mobile.page.getByText("subnet", { exact: true }) }).click()
    const routingField = mobile.page.getByText("routing_domain", { exact: true })
    await expect(routingField).toBeVisible()
    await mobile.page.locator("#contract-inputs").evaluate((heading) => {
      window.scrollTo({ top: window.scrollY + heading.getBoundingClientRect().top - 16, behavior: "instant" })
    })
    await expect(routingField).toBeInViewport()
    await mobile.page.screenshot({ path: join(temporary, "mobile-contract.png"), animations: "disabled" })
  } finally {
    await mobile.context.close()
  }

  const tour = await pageFor({ viewport, recordVideo: { dir: temporary, size: viewport } })
  const video = tour.page.video()
  try {
    await openCatalog(tour.page)
    await tour.page.waitForTimeout(3300)
    await tour.page.getByRole("searchbox", { name: "Search packages" }).pressSequentially("atlas/network", { delay: 95 })
    await tour.page.getByRole("button", { name: "Search", exact: true }).click()
    await expect(packageList(tour.page).getByRole("listitem")).toHaveCount(1)
    await tour.page.waitForTimeout(4100)

    await openNetwork(tour.page)
    await tour.page.waitForTimeout(2500)
    await releaseTab(tour.page, "Contract").click()
    await tour.page.locator("summary").filter({ has: tour.page.getByText("subnet", { exact: true }) }).click()
    await expect(tour.page.getByText("routing_domain", { exact: true })).toBeVisible()
    await tour.page.waitForTimeout(6600)

    await openBreakingComparison(tour.page)
    await tour.page.waitForTimeout(6200)
    await versionSelect(tour.page).selectOption(compatible)
    await expect(tour.page.getByLabel("Baseline", { exact: true }).locator(`option[value="${baseline}"]`)).toHaveCount(1)
    await tour.page.getByLabel("Baseline", { exact: true }).selectOption(baseline)
    await expect(tour.page.getByText(/changes? to review/)).toBeVisible()
    await openChange(tour.page, "subnet.ipv6", "optional bool")
    await tour.page.waitForTimeout(6600)

    await versionSelect(tour.page).selectOption(network)
    await releaseTab(tour.page, "Install").click()
    await expect(tour.page.getByRole("heading", { name: "Install this release" })).toBeVisible()
    await tour.page.getByRole("button", { name: "OpenTofu", exact: true }).click()
    const init = tour.page.getByRole("textbox", { name: "Initialize the working directory" })
    await expect(init).toHaveValue("tofu init")
    const snippet = tour.page.getByRole("textbox", { name: "Configuration" })
    await expect(snippet).toHaveValue(/version = "1\.4\.0"/)
    await expect(tour.page.getByRole("heading", { name: "Required inputs" })).toBeVisible()
    const validation = tour.page.getByText(/Supply subnet before validation/)
    await expect(validation).toBeVisible()
    await init.scrollIntoViewIfNeeded()
    await expect(snippet).toBeInViewport()
    await expect(validation).toBeInViewport()
    await expect(init).toBeInViewport()
    await tour.page.waitForTimeout(6100)
  } finally {
    await tour.context.close()
  }
  if (border.length) {
    throw new Error(`The demo attempted requests outside its registry origin: ${[...new Set(border)].join(", ")}`)
  }
  if (pageErrors.length) throw new Error(`${pageErrors.length} unhandled browser errors during the tour.`)
  if (!video) throw new Error("Chromium did not attach a recording to the tour.")
  await mkdir(output, { recursive: true })
  for (const shot of shots) await copyFile(join(temporary, shot), join(output, shot))
  await copyFile(await video.path(), join(output, "tour.webm"))
  console.log("Recorded catalog, release contract, breaking and additive comparisons, and exact OpenTofu install instructions.")
  console.log("All browser requests stayed inside the disposable registry origin.")
} finally {
  if (browser) await browser.close()
  await rm(temporary, { recursive: true })
}
