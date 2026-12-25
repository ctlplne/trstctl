import { expect, test } from "@playwright/test";
import { signIn, spaceSmoke } from "./helpers";

/** S-C4 shell smoke: the unified shell works in a real browser — rail
 * switching, scoped sidebars, the command palette, and the Secrets
 * legacy-redirect. Behavior depth lives in Vitest; this proves the shipped
 * bundle against a served backend. */

test.beforeEach(async ({ page }) => {
  await signIn(page);
});

test("Home shows the worklists and the rail lists every space", async ({ page }) => {
  const rail = page.getByRole("navigation", { name: "Tools" });
  await expect(rail.getByRole("button", { name: "Home" })).toHaveAttribute("aria-current", "true");
  for (const { space } of spaceSmoke) {
    await expect(rail.getByRole("button", { name: space })).toBeVisible();
  }
  await expect(page.getByRole("navigation", { name: /primary/i }).getByRole("link", { name: /guided setup/i })).toBeVisible();
});

test("mobile shell groups account and preferences into one menu", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  const account = page.getByRole("button", { name: "Account and preferences" });
  await expect(account).toBeVisible();
  await account.click();

  const menu = page.getByRole("dialog", { name: "Account and preferences" });
  await expect(menu).toBeVisible();
  await expect(menu).toContainText("eval-admin@trstctl.local");
  await expect(menu.getByRole("combobox", { name: "Language" })).toBeVisible();
  await expect(menu.getByRole("button", { name: /Theme:/ })).toBeVisible();
  await expect(menu.getByRole("button", { name: "Open keyboard shortcuts" })).toBeVisible();
  await expect(menu.getByRole("button", { name: "Sign out" })).toBeVisible();
});

test("mobile first-run shows only the current step and its nearest context", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/wizard");

  await expect(page.getByRole("heading", { level: 1, name: "Set up trstctl" })).toBeVisible();
  await expect(page).toHaveTitle(/^Set up trstctl · trstctl$/);
  const full = page.getByTestId("full-step-progress");
  await expect(full).not.toHaveAttribute("open");
  await expect(full.getByRole("list")).toBeHidden();
  await expect(full.getByText("View all setup steps")).toBeVisible();
  const compact = page.getByTestId("compact-step-progress");
  await expect(compact).toBeVisible();
  await expect(compact.getByRole("listitem")).toHaveCount(2);
  const nearby = compact.getByRole("listitem");
  await expect(nearby.nth(0)).toHaveAttribute("aria-current", "step");
  await expect(nearby.nth(0)).toContainText("Set up your organization");
  await expect(nearby.nth(1)).toContainText("Check signing");
  await expect(compact).not.toContainText("Enable protocols");
  await expect(compact).not.toContainText("Complete");

  await full.getByText("View all setup steps").click();
  const allSteps = full.getByRole("listitem");
  await expect(allSteps).toHaveCount(8);
  await expect(allSteps.nth(0)).toContainText("Set up your organization");
  await expect(allSteps.nth(1)).toContainText("Check signing");
  await expect(allSteps.nth(2)).toContainText("Enable protocols");
  await expect(allSteps.nth(6)).toContainText("Warnings");
  await expect(allSteps.last()).toContainText("Complete");
});

for (const { space, row } of spaceSmoke) {
  test(`rail switch into ${space} scopes the sidebar`, async ({ page }) => {
    const rail = page.getByRole("navigation", { name: "Tools" });
    await rail.getByRole("button", { name: space }).click();
    await expect(rail.getByRole("button", { name: space })).toHaveAttribute("aria-current", "true");
    await expect(page.getByRole("navigation", { name: /primary/i }).getByRole("link", { name: new RegExp(row, "i") })).toBeVisible();
  });
}

test("command palette opens, groups by space, and jumps", async ({ page }) => {
  await page.keyboard.press(process.platform === "darwin" ? "Meta+k" : "Control+k");
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await dialog.getByRole("searchbox").fill("ssh trust");
  await dialog
    .getByRole("button", { name: /ssh trust/i })
    .first()
    .click();
  await expect(page).toHaveURL(/\/ssh$/);
  await expect(page.getByRole("heading", { level: 1, name: "SSH access" })).toBeVisible();
});

test("inventory search keeps the route under the operator's pointer", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.keyboard.press(process.platform === "darwin" ? "Meta+k" : "Control+k");
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  const now = new Date();
  await page.clock.install({ time: now });
  await page.clock.pauseAt(new Date(now.getTime() + 1000));
  // Hold one inventory response across the route selection so the debounce and
  // network wait happen between pressing and releasing the pointer.
  let release!: () => void;
  const pending = new Promise<void>((resolve) => (release = resolve));
  await page.route("**/api/v1/certificates?*", async (route) => {
    await pending;
    await route.continue();
  });
  try {
    await dialog.getByRole("searchbox").fill("ssh trust");
    const button = dialog.getByRole("button", { name: /ssh trust/i }).first();
    const box = await button.boundingBox();
    if (!box) throw new Error("The SSH route has no pointer target");
    await page.mouse.move(box.x + box.width / 2, box.y + 6);
    await page.mouse.down();
    await page.clock.runFor(300);
    await expect(dialog.getByText("Searching inventory...")).toBeVisible();
    await page.mouse.up();
  } finally {
    release();
    await page.clock.resume();
  }
  await expect(page).toHaveURL(/\/ssh$/);
  await expect(page.getByRole("heading", { level: 1, name: "SSH access" })).toBeVisible();
});

test("legacy /secrets?tab= deep links redirect to the workspace routes", async ({ page }) => {
  await page.goto("/secrets?tab=engines");
  await expect(page).toHaveURL(/\/secrets\/engines$/);
  await expect(page.getByRole("heading", { level: 1, name: "Automatic secret sources" })).toBeVisible();
});

// Layout regression only. A fresh tenant has no bundles. Supply one read-only
// list response to exercise a long identifier without changing anyone's grants.
test("mobile Agent access keeps a populated bundle inside the page and exposes its actions by keyboard", async ({ page }) => {
  const name = "certificatereviewforregionaloperations";
  await page.setViewportSize({ width: 390, height: 844 });
  await page.route("**/api/v1/access/bundles", async (route) => {
    expect(route.request().method()).toBe("GET");
    await route.fulfill({
      json: {
        items: [
          {
            id: "layout-only",
            name,
            description: "",
            permissions: ["certs:read"],
            access_targets: [],
            audiences: ["ci"],
            max_run_ttl_seconds: 900,
            revision: 1,
            created_by: "layout",
            created_at: "2026-12-16T00:00:00Z",
            updated_at: "2026-12-16T00:00:00Z",
            live_grants: 0,
            active_runs: 0,
          },
        ],
      },
    });
  });
  await page.goto("/admin/agent-access");
  const bundle = page.getByRole("button", { name, exact: true });
  await expect(bundle).toBeVisible();
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
  const group = page.getByRole("group", { name: "Bundles", exact: true });
  await group.focus();
  await expect(group).toBeFocused();
  await page.keyboard.press("ArrowRight");
  await expect.poll(() => group.evaluate((element) => element.scrollLeft)).toBeGreaterThan(0);
  await bundle.focus();
  await page.keyboard.press("Tab");
  const remove = group.getByRole("button", { name: "Delete", exact: true });
  await expect(remove).toBeFocused();
  await expect(remove).toBeInViewport({ ratio: 1 });
  expect(await page.evaluate(() => window.scrollX)).toBe(0);
});
