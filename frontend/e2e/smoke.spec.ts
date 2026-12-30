import { expect, test, type Page } from "@playwright/test";

/** Select the target <option> whose text contains the target name. */
async function selectTargetByName(page: Page, name: string) {
  const select = page.locator("#scan-target");
  // Wait for the async targets fetch to populate the dropdown.
  await expect(select.locator("option")).not.toHaveCount(1, { timeout: 15_000 });
  const index = await select.evaluate((el, n) => {
    const opts = Array.from((el as HTMLSelectElement).options);
    return opts.findIndex((o) => (o.textContent ?? "").includes(n));
  }, name);
  expect(index, `target option for "${name}"`).toBeGreaterThanOrEqual(0);
  await select.selectOption({ index });
}

/**
 * End-to-end smoke test: dashboard -> target -> spec import -> scan ->
 * findings -> comparison. Runs against the real backend + lab.
 */

const LAB_URL = "http://127.0.0.1:8001";
const stamp = Date.now();

test.describe.configure({ mode: "serial" });

let targetName = "";

test("dashboard loads with real backend data", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();
  await expect(page.getByRole("main").getByText("Targets", { exact: true })).toBeVisible();
  await expect(page.getByText("Endpoints discovered")).toBeVisible();
});

test("register lab target", async ({ page }) => {
  targetName = `E2E Lab ${stamp}`;
  await page.goto("/targets");
  await page.getByRole("button", { name: "Register target" }).click();
  await page.getByLabel("Name").fill(targetName);
  await page.getByLabel("Base URL").fill(LAB_URL);
  await page.getByLabel("Target type").selectOption("lab");
  await page.getByRole("button", { name: "Register", exact: true }).click();
  await expect(page.getByText(targetName)).toBeVisible();
});

test("import lab OpenAPI spec", async ({ page }) => {
  await page.goto("/targets");
  const row = page.getByRole("row", { name: new RegExp(targetName) });
  await row.getByText("Import spec").click();
  // Default mode is paste; switch to URL fetch of the lab's live spec.
  await page.getByRole("button", { name: "Fetch from URL" }).click();
  await expect(page.getByLabel("Spec URL")).toHaveValue(`${LAB_URL}/openapi.json`);
  await page.getByRole("button", { name: "Import", exact: true }).click();
  await expect(page.getByText(/Imported \d+ endpoint/)).toBeVisible({ timeout: 30_000 });
});

test("run scan and view findings", async ({ page }) => {
  await page.goto("/targets");
  const row = page.getByRole("row", { name: new RegExp(targetName) });
  await row.getByText("Scans").click();
  await page.waitForURL(/\/scans\?target=\d+/);
  await page.getByRole("link", { name: "New scan" }).click();
  await expect(page.getByRole("heading", { name: "Run an assessment" })).toBeVisible();

  await selectTargetByName(page, targetName);
  await page.getByRole("checkbox", { name: /Dynamic testing/ }).check();
  await page.getByLabel("User A token").fill("lab-token-alice");
  await page.getByLabel("User B token").fill("lab-token-bob");
  await page.getByLabel("Admin token").fill("lab-token-admin");
  await page.getByRole("button", { name: "Start scan" }).click();

  // Scan runs synchronously; wait for the results page.
  await page.waitForURL(/\/scans\/\d+/, { timeout: 120_000 });
  await expect(page.getByText("Assessment results")).toBeVisible();
  await expect(page.getByText("completed")).toBeVisible();
  // Real findings from the vulnerable lab must be listed.
  await expect(page.getByRole("table").getByText(/BOLA|Privileged|CORS|rate limiting/i).first()).toBeVisible();
});

test("run second scan and compare", async ({ page }) => {
  await page.goto("/scans");
  // Open the most recent completed assessment scan for our target.
  const firstScanLink = page.locator("table tbody tr").first().getByRole("link");
  await firstScanLink.click();
  await expect(page.getByText("Assessment results")).toBeVisible();

  // Start a second scan via the UI for comparison.
  await page.goto("/scans/new");
  await expect(page.getByRole("heading", { name: "Run an assessment" })).toBeVisible();
  await selectTargetByName(page, targetName);
  await page.getByRole("button", { name: "Start scan" }).click();
  await page.waitForURL(/\/scans\/\d+/, { timeout: 120_000 });
  await expect(page.getByText("completed")).toBeVisible();

  // Compare current scan against the earlier one (stable id, not DOM order).
  // The baseline <select> only renders after the scans list finishes loading.
  const baseline = page.locator("#compare-baseline");
  await expect(baseline).toBeVisible({ timeout: 15_000 });
  await expect(baseline.locator("option")).not.toHaveCount(1, { timeout: 15_000 });
  const options = await baseline.locator("option").allTextContents();
  const other = options.find((o) => o.startsWith("#"));
  expect(other).toBeTruthy();
  await baseline.selectOption({ label: other! });
  await page.getByRole("button", { name: "Compare" }).click();
  await expect(page.getByText("New findings")).toBeVisible();
  await expect(page.getByText("Resolved")).toBeVisible();
  await expect(page.getByText("Persistent")).toBeVisible();
});
