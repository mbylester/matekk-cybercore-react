import { expect, test } from "@playwright/test";

const PHONE = { width: 390, height: 844 };
const PAGES = [
  "/", "/threat-map", "/alerts", "/event-management", "/logs", "/attacker-detection", "/attacker-detection?view=agents",
  "/detection-rules", "/validation", "/cases", "/tasks", "/search", "/host-graphs", "/mitre", "/reconnaissance",
  "/threat-intel", "/assets", "/playbooks", "/soar", "/workflow-builder", "/nist-csf", "/operations", "/reports", "/audit-log",
  "/collector", "/integrations", "/lan-setup", "/admin/users", "/settings"
];

// The live event connection never goes idle, so wait for the loading placeholders instead.
async function settled(page) {
  await expect(page.locator(".MuiSkeleton-root, .MuiCircularProgress-root")).toHaveCount(0);
  await page.waitForTimeout(300);
}

const isCutOff = locator => locator.evaluate(node => node.scrollWidth > node.clientWidth);
const scrollsSideways = locator => locator.evaluate(node => {
  for (let box = node; box && box !== document.body; box = box.parentElement) {
    if (box.scrollWidth > box.clientWidth + 1 && getComputedStyle(box).overflowX !== "visible") return true;
  }
  return false;
});

// Statuses are stored in lower case and capitalised by the page.
const ignoringCase = text => new RegExp(`^${text.replaceAll(".", "\\.")}$`, "i");

test.describe("phone", () => {
  test.use({ viewport: PHONE });

  test("each alert is a card that shows every detail", async ({ page }) => {
    await page.goto("/alerts");
    const cards = page.getByRole("list", { name: "Alerts" }).getByRole("listitem");
    await expect(cards).toHaveCount(6);
    const card = cards.filter({ hasText: "#128500" });
    for (const text of ["Persistence", "Critical", "Investigating", "demo-domain-controller-01.lab.example", "203.0.113.145", "192.0.2.110"]) {
      const value = card.getByText(ignoringCase(text));
      await expect(value).toBeVisible();
      expect(await isCutOff(value), text).toBe(false);
    }
    expect(await scrollsSideways(card)).toBe(false);
    await card.getByRole("button", { name: "Open alert 128500: Persistence" }).click();
    await expect(page.getByText("DETECTION #128500")).toBeVisible();
  });

  test("alert cards can be selected together and sorted", async ({ page }) => {
    await page.goto("/alerts");
    const cards = page.getByRole("list", { name: "Alerts" }).getByRole("listitem");
    await expect(cards.first()).toContainText("#503");
    await page.getByRole("combobox", { name: "Sort alerts" }).selectOption({ label: "Oldest first" });
    await expect(cards.last()).toContainText("#503");
    await page.getByRole("checkbox", { name: "Select all unlinked visible alerts" }).check();
    await expect(page.getByText("6/50 unlinked alerts selected")).toBeVisible();
  });

  test("alert filters stay closed until opened and show how many are active", async ({ page }) => {
    await page.goto("/alerts");
    const cards = page.getByRole("list", { name: "Alerts" }).getByRole("listitem");
    await expect(cards).toHaveCount(6);
    await expect(cards.first()).toBeInViewport();
    const severity = page.getByRole("combobox", { name: "Severity" });
    await expect(severity).toBeHidden();
    await page.getByRole("button", { name: "Filters", exact: true }).click();
    await severity.click();
    await page.getByRole("option", { name: "medium" }).click();
    await expect(cards).toHaveCount(1);
    const toggle = page.getByRole("button", { name: "Filters, 1 active" });
    await expect(toggle).toHaveAttribute("aria-expanded", "true");
    await toggle.click();
    await expect(severity).toBeHidden();
    await expect(cards).toHaveCount(1);
  });

  for (const [path, field, content] of [["/cases", "Response SLA", "CASE-101"], ["/detection-rules", "Platform", "SSH brute force"]]) {
    test(`filters fold away and rows are cards on ${path}`, async ({ page }) => {
      await page.goto(path);
      const row = page.getByRole("row").filter({ hasText: content });
      await expect(row).toBeVisible();
      expect(await scrollsSideways(row)).toBe(false);
      await expect(page.getByRole("combobox", { name: field })).toBeHidden();
      await page.getByRole("button", { name: "Filters", exact: true }).click();
      await expect(page.getByRole("combobox", { name: field })).toBeVisible();
    });
  }

  for (const path of PAGES) {
    test(`nothing is wider than the screen on ${path}`, async ({ page }) => {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      await settled(page);
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(PHONE.width);
    });
  }

  test("opening a menu group keeps the menu open", async ({ page }) => {
    await page.goto("/");
    await page.getByRole("button", { name: "Open navigation" }).click();
    await page.getByRole("button", { name: "Automation" }).click();
    await page.getByRole("link", { name: "Workflow Builder" }).click();
    await expect(page).toHaveURL(/workflow-builder/);
    await expect(page.getByRole("button", { name: "Automation" })).toBeHidden();
  });
});

for (const width of [1280, 1366]) {
  test(`alert numbers, statuses and hosts are shown in full at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 768 });
    await page.goto("/alerts");
    for (const text of ["#128500", "#128499", "Investigating", "Acknowledged", "198.51.100.107", "demo-domain-controller-01.lab.example"]) {
      const value = page.getByText(ignoringCase(text)).last();
      await expect(value).toBeVisible();
      const cutOff = await value.evaluate(node => {
        const box = node.getBoundingClientRect();
        for (let parent = node; parent && parent.tagName !== "MAIN"; parent = parent.parentElement) {
          const { overflowX } = getComputedStyle(parent);
          if (overflowX === "visible") continue;
          const outer = parent.getBoundingClientRect();
          if (parent.scrollWidth > parent.clientWidth + 1 || box.right > outer.right + 1 || (parent.contains(node) && getComputedStyle(parent).webkitLineClamp !== "none" && parent.scrollHeight > parent.clientHeight + 1)) return true;
        }
        return false;
      });
      expect(cutOff, text).toBe(false);
    }
  });
}

test("filters are open on a desktop, with no button to fold them", async ({ page }) => {
  await page.goto("/alerts");
  await expect(page.getByRole("combobox", { name: "Severity" })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Filters/ })).toHaveCount(0);
});

test.describe("sidebar", () => {
  test("groups open, close and stay that way on the next page", async ({ page }) => {
    await page.goto("/");
    const nav = page.getByRole("navigation", { name: "Main" });
    const system = nav.getByRole("button", { name: "System" });
    await expect(system).toHaveAttribute("aria-expanded", "false");
    await expect(nav.getByRole("link", { name: "Integrations" })).toBeHidden();
    await system.click();
    await nav.getByRole("button", { name: "Detection", exact: true }).click();
    await expect(nav.getByRole("link", { name: "Detection Rules" })).toBeHidden();
    await nav.getByRole("link", { name: "Integrations" }).click();
    await expect(page.getByRole("heading", { level: 1 })).toContainText("Integrations");
    await expect(nav.getByRole("link", { name: "Settings" })).toBeVisible();
    await expect(nav.getByRole("link", { name: "Detection Rules" })).toBeHidden();
  });

  test("the group of the current page is open", async ({ page }) => {
    await page.goto("/audit-log");
    const link = page.getByRole("navigation", { name: "Main" }).getByRole("link", { name: "Audit Log" });
    await expect(link).toBeVisible();
    await expect(link).toHaveAttribute("aria-current", "page");
  });
});

test("the first Tab press offers a link that skips the menu", async ({ page }) => {
  await page.goto("/alerts");
  await expect(page.getByRole("checkbox", { name: "Select alert 503" })).toBeVisible();
  const skip = page.getByRole("link", { name: "Skip to main content" });
  await page.keyboard.press("Tab");
  await expect(skip).toBeFocused();
  await expect(skip).toBeInViewport({ ratio: 1 });
  await page.keyboard.press("Enter");
  await expect(page.getByRole("main")).toBeFocused();
  await page.keyboard.press("Tab");
  expect(await page.evaluate(() => Boolean(document.activeElement.closest("main")))).toBe(true);
});

test.describe("wording", () => {
  // Setup guides and connection settings must name the real products and keys.
  for (const path of PAGES.filter(item => !["/lan-setup", "/integrations"].includes(item))) {
    test(`no developer terms on ${path}`, async ({ page }) => {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
      await settled(page);
      if (path === "/operations") await expect(page.getByText("Last received:")).toBeVisible();
      // The workflow canvas keeps the credit its library asks for.
      await page.locator(".react-flow__attribution").evaluateAll(nodes => nodes.forEach(node => node.remove()));
      const text = await page.locator("body").innerText();
      expect(text).not.toMatch(/FastAPI|\bSSE\b|PostgreSQL|\bRedis\b|React|\bbackend\b|persisted|\/ready|\bAPI\b(?! keys?)|fallback|polling|undefined|non-synthetic|TEST-NET/i);
    });
  }
});

test.describe("coverage", () => {
  const FIGURE = "3 of 40";

  for (const [path, region] of [["/", "Techniques covered"], ["/validation", "Techniques covered"], ["/mitre", "Techniques covered"]]) {
    test(`${path} shows the same coverage figure and its environment`, async ({ page }) => {
      await page.goto(path);
      const figure = page.getByRole("group", { name: region }).first();
      await expect(figure).toContainText(FIGURE);
      await expect(figure).toContainText("Environment: test");
      await expect(page.getByText(/claimed coverage/i)).toHaveCount(0);
    });
  }

  test("the matrix follows the environment you choose", async ({ page }) => {
    await page.goto("/mitre");
    await expect(page.getByRole("group", { name: "Techniques covered" })).toContainText("Environment: test");
    await page.getByRole("combobox", { name: "Environment" }).click();
    await page.getByRole("option", { name: "dev" }).click();
    await expect(page.getByRole("group", { name: "Techniques covered" })).toContainText("Environment: dev");
    await expect(page).toHaveURL(/environment=dev/);
  });
});

test("an unknown address says so instead of opening the dashboard", async ({ page }) => {
  await page.goto("/no-such-page?x=1");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Page not found");
  await expect(page.getByText("/no-such-page")).toBeVisible();
  await expect(page).toHaveURL(/no-such-page/);
  await page.getByRole("link", { name: "Go to the dashboard" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toContainText("SOC overview");
});

for (const colorScheme of ["light", "dark"]) {
  for (const viewport of [PHONE, { width: 1366, height: 768 }]) {
    test(`threat map labels are readable in ${colorScheme} mode at ${viewport.width}px`, async ({ browser }) => {
      const page = await browser.newPage({ viewport, colorScheme });
      await page.goto("/threat-map");
      const labels = page.locator("svg text");
      await expect(labels.first()).toBeVisible();
      const results = await labels.evaluateAll(nodes => {
        const luminance = color => {
          const [r, g, b] = color.match(/[\d.]+/g).map(Number).map(value => value / 255)
            .map(value => value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4);
          return 0.2126 * r + 0.7152 * g + 0.0722 * b;
        };
        const svg = nodes[0].ownerSVGElement;
        const outer = svg.getBoundingClientRect();
        const background = luminance(getComputedStyle(svg.parentElement).backgroundColor);
        return nodes.map(node => {
          const text = luminance(getComputedStyle(node).fill);
          const box = node.getBoundingClientRect();
          return {
            label: node.textContent,
            contrast: (Math.max(text, background) + 0.05) / (Math.min(text, background) + 0.05),
            size: parseFloat(getComputedStyle(node).fontSize) * svg.getScreenCTM().a,
            inside: box.left >= outer.left && box.right <= outer.right,
            box: { left: box.left, right: box.right, top: box.top, bottom: box.bottom }
          };
        });
      });
      for (const result of results) {
        expect(result.contrast, `${result.label} contrast`).toBeGreaterThanOrEqual(4.5);
        expect(result.size, `${result.label} size`).toBeGreaterThanOrEqual(10.5);
        expect(result.inside, `${result.label} inside the map`).toBe(true);
      }
      const badge = await page.getByLabel(/^Live alert stream/).boundingBox();
      const nodes = await page.locator("svg [role=button]").evaluateAll(items => items.map(item => item.getBoundingClientRect().top));
      expect(Math.min(...nodes, ...results.map(result => result.box.top)), "nodes start below the live badge").toBeGreaterThanOrEqual(badge.y + badge.height);
      for (const [index, a] of results.entries()) {
        for (const b of results.slice(index + 1)) {
          const overlap = Math.min(a.box.right, b.box.right) - Math.max(a.box.left, b.box.left) > 1
            && Math.min(a.box.bottom, b.box.bottom) - Math.max(a.box.top, b.box.top) > 3;
          expect(overlap, `${a.label} overlaps ${b.label}`).toBe(false);
        }
      }
      await page.close();
    });
  }
}

test("date pickers and lists the browser draws follow the theme", async ({ browser }) => {
  for (const colorScheme of ["dark", "light"]) {
    const page = await browser.newPage({ colorScheme });
    await page.goto("/alerts");
    await expect(page.getByLabel("From date")).toHaveCSS("color-scheme", colorScheme);
    await page.close();
  }
});

test("critical and high labels are readable in dark mode", async ({ browser }) => {
  const page = await browser.newPage({ colorScheme: "dark" });
  await page.goto("/alerts");
  for (const severity of ["critical", "high"]) {
    const label = page.locator(".MuiChip-root").filter({ hasText: new RegExp(`^${severity}$`, "i") }).first();
    await expect(label).toBeVisible();
    const contrast = await label.evaluate(node => {
      const luminance = color => {
        const [r, g, b] = color.match(/[\d.]+/g).map(value => value / 255)
          .map(value => value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4);
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;
      };
      const { color, backgroundColor } = getComputedStyle(node);
      const [dark, light] = [luminance(color), luminance(backgroundColor)].sort((a, b) => a - b);
      return (light + 0.05) / (dark + 0.05);
    });
    expect(contrast, severity).toBeGreaterThanOrEqual(4.5);
  }
  await page.close();
});
