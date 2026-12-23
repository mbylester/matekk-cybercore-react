import { expect, test } from "@playwright/test";

const API = /\/api\/(v1|ready)/;
const PHONE = { width: 390, height: 844 };

const isCutOff = locator => locator.evaluate(node => node.scrollWidth > node.clientWidth);

// Keeps matching requests waiting until the returned function is called.
async function holdRequests(page, pattern) {
  let release;
  const released = new Promise(resolve => { release = resolve; });
  await page.route(pattern, async route => {
    await released;
    await route.continue().catch(() => {});
  });
  return release;
}

async function tabTo(page, locator) {
  for (let presses = 0; presses < 120; presses += 1) {
    await page.keyboard.press("Tab");
    if (await locator.evaluate(node => node === document.activeElement).catch(() => false)) return;
  }
  throw new Error("Tab never reached the control.");
}

test.describe("phone header", () => {
  test.use({ viewport: PHONE });

  for (const [path, title] of [["/", "SOC overview"], ["/alerts", "Alerts"], ["/cases", "Cases"], ["/validation", "Validation"]]) {
    test(`navigation opens and nothing overflows on ${path}`, async ({ page }) => {
      await page.goto(path);
      const heading = page.getByRole("heading", { level: 1 });
      await expect(heading).toContainText(title);
      await page.waitForLoadState("load");
      expect(await isCutOff(heading)).toBe(false);
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(PHONE.width);
      // A normal click fails if another control covers the button.
      await page.getByRole("button", { name: "Open navigation" }).click({ timeout: 3000 });
      await expect(page.getByRole("link", { name: "Detection Rules" })).toBeVisible();
    });
  }

  test("secondary actions are in the overflow menu", async ({ page }) => {
    await page.goto("/alerts");
    await expect(page.getByRole("button", { name: "Sign out" })).toBeHidden();
    await page.getByRole("button", { name: "More actions" }).click();
    for (const name of ["Refresh", "PDF report", "Export", "Sign out"]) {
      await expect(page.getByRole("button", { name, exact: true })).toBeInViewport({ ratio: 1 });
    }
    await expect(page.getByText("CONNECTED", { exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("button", { name: "Sign out" })).toBeHidden();
    await expect(page.getByRole("button", { name: "More actions" })).toBeFocused();
  });
});

test.describe("keyboard", () => {
  test("an alert can be opened, worked and closed", async ({ page, request }) => {
    await request.post("http://127.0.0.1:8765/reset");
    await page.goto("/alerts");
    const row = page.getByRole("button", { name: "Open alert 503: Brute force" });
    await expect(row).toBeVisible();
    await tabTo(page, row);
    await page.keyboard.press("Enter");
    await expect(page.getByText("DETECTION #503")).toBeVisible();

    const acknowledge = page.getByRole("button", { name: "Acknowledge", exact: true });
    await tabTo(page, acknowledge);
    await page.keyboard.press("Enter");
    await expect(page.getByText("new → acknowledged")).toBeVisible();

    const investigate = page.getByRole("button", { name: "Mark investigating" });
    await tabTo(page, investigate);
    await page.keyboard.press("Space");
    await expect(page.getByText("acknowledged → investigating")).toBeVisible();

    await page.keyboard.press("Escape");
    await expect(page.getByText("DETECTION #503")).toBeHidden();
    await expect(row).toBeFocused();
  });

  test("focus stays on the alert when the list refreshes", async ({ page }) => {
    await page.clock.install();
    await page.goto("/alerts");
    const row = page.getByRole("button", { name: "Open alert 502: Command execution" });
    await row.focus();
    await page.route(/\/detection\/alerts\?/, async route => {
      const response = await route.fetch();
      const alerts = await response.json();
      await route.fulfill({ json: [{ ...alerts[0], id: 504, attack_type: "New arrival" }, ...alerts] });
    });
    await page.clock.fastForward(11000);
    await expect(page.getByText("New arrival")).toBeVisible();
    await expect(row).toBeFocused();
  });

  test("focus stays on the checkbox after selecting an alert", async ({ page }) => {
    await page.goto("/alerts");
    const checkbox = page.getByRole("checkbox", { name: "Select alert 502" });
    await checkbox.focus();
    await page.keyboard.press("Space");
    await expect(checkbox).toBeChecked();
    await expect(checkbox).toBeFocused();
  });

  test("a case can be opened and closed", async ({ page }) => {
    await page.goto("/cases");
    const row = page.getByRole("button", { name: "Open case CASE-101: Review sign-ins on demo-ws-01" });
    await expect(row).toBeVisible();
    await tabTo(page, row);
    await page.keyboard.press("Enter");
    await expect(page.getByText("CASE CASE-101")).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByText("CASE CASE-101")).toBeHidden();
    await expect(row).toBeFocused();
  });
});

for (const viewport of [PHONE, { width: 1024, height: 768 }, { width: 1366, height: 768 }]) {
  test(`dashboard title and Critical badge are not cut off at ${viewport.width}px`, async ({ page }) => {
    await page.setViewportSize(viewport);
    await page.goto("/");
    const badge = page.locator(".MuiChip-label", { hasText: /^critical$/i }).first();
    await expect(badge).toBeAttached();
    expect(await isCutOff(page.getByRole("heading", { level: 1 }))).toBe(false);
    expect(await isCutOff(badge)).toBe(false);
  });
}

test.describe("loading", () => {
  for (const path of ["/", "/alerts", "/cases", "/tasks", "/threat-map", "/threat-intel", "/assets", "/detection-rules", "/attacker-detection?view=agents"]) {
    test(`${path} shows no zeros or Disconnected before data arrives`, async ({ page }) => {
      const release = await holdRequests(page, API);
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      await expect(page.getByText("CONNECTING", { exact: true })).toBeVisible();
      await expect(page.getByText(/disconnected|unreachable|no response|unavailable/i)).toHaveCount(0);
      await expect(page.getByText(/^0$|\(0\)|\b0 (of|alert|reviewed|critical|total|closures|recently|nodes)/).filter({ visible: true })).toHaveCount(0);
      release();
      await expect(page.getByText("CONNECTED", { exact: true })).toBeVisible();
    });
  }

  test("a failed connection still shows Disconnected", async ({ page }) => {
    await page.route("**/api/v1/stream", route => route.abort());
    await page.goto("/alerts");
    await expect(page.getByText("DISCONNECTED", { exact: true })).toBeVisible();
  });

  test("an unreachable backend is still reported on the dashboard", async ({ page }) => {
    await page.route(API, route => route.abort());
    await page.goto("/");
    await expect(page.getByText("DISCONNECTED", { exact: true })).toBeVisible();
    await expect(page.getByText("The server can’t be reached", { exact: true })).toBeVisible();
  });
});

test.describe("detection rules", () => {
  const rows = page => page.getByRole("table", { name: "Detection rules" }).getByRole("row");

  async function choose(page, label, option) {
    await page.getByRole("combobox", { name: label }).click();
    await page.getByRole("option", { name: option, exact: true }).click();
  }

  test("each rule shows its severity and lifecycle status", async ({ page }) => {
    await page.goto("/detection-rules");
    await expect(page.getByRole("columnheader", { name: "Severity" })).toBeVisible();
    await expect(page.getByRole("columnheader", { name: "Lifecycle" })).toBeVisible();
    const row = rows(page).filter({ hasText: "4104" });
    await expect(row.getByText("critical", { exact: true })).toBeVisible();
    await expect(row.getByText("testing", { exact: true })).toBeVisible();
    await expect(rows(page).filter({ hasText: "9301" }).getByText("varies", { exact: true })).toBeVisible();
  });

  test("rules can be filtered by severity and lifecycle", async ({ page }) => {
    await page.goto("/detection-rules");
    await expect(rows(page)).toHaveCount(8);
    await choose(page, "Severity", "high");
    await expect(rows(page)).toHaveCount(3);
    await choose(page, "Lifecycle", "stable");
    await expect(rows(page)).toHaveCount(2);
    await expect(rows(page).last()).toContainText("SSH brute force");
  });
});
