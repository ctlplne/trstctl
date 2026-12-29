// Opens every console route with the preview data at 390 and 820 px and fails
// when the page itself scrolls sideways. A table may scroll inside its own
// region; the page body may not.
//
// Usage: node scripts/check-narrow-windows.mjs http://127.0.0.1:5173 [--browser /path/to/chromium]
import { readFileSync } from "node:fs";
import { chromium } from "playwright";

const base = process.argv[2] ?? "http://127.0.0.1:5173";
const browserFlag = process.argv.indexOf("--browser");
const executablePath = browserFlag > 0 ? process.argv[browserFlag + 1] : undefined;
const widths = process.argv.includes("--wide") ? [820] : [390, 820];
const onlyFlag = process.argv.indexOf("--only");

const app = readFileSync(new URL("../src/App.tsx", import.meta.url), "utf8");
const routes = ["/", ...new Set([...app.matchAll(/<Route path="([a-z][^"*]*)"/g)].map((match) => `/${match[1]}`))].filter(
  (route) => !["/login", "/setup", "/reauthenticated", "/provider"].includes(route),
);

if (onlyFlag > 0) routes.splice(0, routes.length, ...process.argv[onlyFlag + 1].split(","));
const browser = await chromium.launch(executablePath ? { executablePath } : {});
const failures = [];
for (const width of widths) {
  const page = await browser.newPage({ viewport: { width, height: 900 } });
  await page.goto(base);
  await page
    .getByRole("button", { name: /preview/i })
    .first()
    .click();
  await page.waitForTimeout(1000);
  for (const route of routes) {
    await page.evaluate((path) => {
      history.pushState({}, "", path);
      window.dispatchEvent(new PopStateEvent("popstate"));
    }, route);
    await page.waitForTimeout(1200);
    const result = await page.evaluate(() => {
      // Content may reach past the window and still be hidden by a clipping parent, so the
      // document width alone is not enough: look at every element outside a scrolling region.
      const limit = document.documentElement.clientWidth;
      let overflow = Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - limit;
      let culprit = "";
      let widest = limit;
      for (const element of document.body.querySelectorAll("main *")) {
        const box = element.getBoundingClientRect();
        if (box.width < 2 || box.height < 2 || box.right <= limit + 1) continue;
        const style = getComputedStyle(element);
        if (style.position === "fixed" || style.visibility === "hidden" || style.display === "none") continue;
        let inside = false;
        for (let parent = element.parentElement; parent && parent !== document.body; parent = parent.parentElement) {
          const parentStyle = getComputedStyle(parent);
          if (/(auto|scroll)/.test(parentStyle.overflowX) || parentStyle.position === "fixed" || parent.getAttribute("role") === "dialog") {
            inside = true;
            break;
          }
        }
        if (inside) continue;
        if (box.right > widest) {
          widest = box.right;
          culprit = `${element.tagName.toLowerCase()}${element.id ? `#${element.id}` : ""}.${String(element.className).split(" ").slice(0, 3).join(".")}`;
        }
      }
      overflow = Math.max(overflow, Math.round(widest - limit));
      return { overflow, culprit };
    });
    if (result.overflow > 1) failures.push(`${width}px ${route}: page is ${result.overflow}px wider than the window (${result.culprit})`);
  }
  await page.close();
}
await browser.close();
if (failures.length) {
  console.error(failures.join("\n"));
  process.exit(1);
}
console.log(`No page scrolls sideways at ${widths.join(" and ")} px across ${routes.length} routes.`);
