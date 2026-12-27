import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { sourceFolders } from "@/test/consoleSources";

// PROTECT track (sprint R11): the SURFACE-I01 lock for the SPA's clean XSS posture.
// The audit verified by grep that web/src contains no XSS sink (no
// dangerouslySetInnerHTML, no raw innerHTML assignment, no eval) and stores no auth
// token in localStorage/sessionStorage (only the theme). This guard re-runs that
// scan in CI (cd web && npm test) so a future component cannot quietly reintroduce a
// sink. It changes NO behavior; it fails if a sink or token-in-storage appears.
// The only non-theme storage exceptions are benign, non-auth UI metadata in their
// own approved modules: grid view metadata (column ids, sort, non-sensitive filter
// metadata), the first-run onboarding-complete latch and the dismissed reminder about
// where warnings go — never row payloads, auth tokens, tenant ids, or secrets.

const SRC = path.resolve(__dirname, "..");

// Source files to scan: every .ts/.tsx under web/src, excluding the tests themselves
// (a test may legitimately mention these strings to assert against them).
function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = path.join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      if (entry === "node_modules") continue;
      out.push(...sourceFiles(full));
      continue;
    }
    if (!/\.(ts|tsx)$/.test(entry)) continue;
    // Skip test files and the test-setup shim.
    if (/\.test\.(ts|tsx)$/.test(entry)) continue;
    if (full.includes(`${path.sep}__tests__${path.sep}`)) continue;
    if (full.includes(`${path.sep}test${path.sep}`)) continue;
    out.push(full);
  }
  return out;
}

describe("SPA security sinks (SURFACE-I01)", () => {
  const files = sourceFolders().flatMap(sourceFiles);

  it("scans a non-trivial number of source files (guard is meaningful)", () => {
    // If this drops to ~0 the glob broke and the checks below would be vacuous.
    expect(files.length).toBeGreaterThan(5);
  });

  it("has no XSS sink: no dangerouslySetInnerHTML, raw innerHTML assignment, or eval", () => {
    const offenders: string[] = [];
    // Raw innerHTML *assignment* (x.innerHTML = ...) is the sink; we match the
    // property followed by an '='. dangerouslySetInnerHTML and eval( are flagged
    // outright.
    const innerHTMLAssign = /\.innerHTML\s*=/;
    const outerHTMLAssign = /\.outerHTML\s*=/;
    for (const f of files) {
      const body = readFileSync(f, "utf8");
      const rel = path.relative(SRC, f);
      if (body.includes("dangerouslySetInnerHTML")) {
        offenders.push(`${rel}: dangerouslySetInnerHTML`);
      }
      if (innerHTMLAssign.test(body)) {
        offenders.push(`${rel}: raw innerHTML assignment`);
      }
      if (outerHTMLAssign.test(body)) {
        offenders.push(`${rel}: raw outerHTML assignment`);
      }
      // eval( as a call (allow words like "evaluate"); require a non-word char before.
      if (/(^|[^A-Za-z0-9_])eval\s*\(/.test(body)) {
        offenders.push(`${rel}: eval(`);
      }
    }
    expect(offenders, `XSS sink(s) found in web/src:\n${offenders.join("\n")}`).toEqual([]);
  });

  it("never leaks internal BACKEND-*/FE-PTR-* ticket IDs into user-facing pages or components", () => {
    // User-facing copy must not expose internal engineering ticket IDs. This locks
    // the cleanup so the IDs can never leak back into the product UI. Scans every
    // source file under src/pages and src/components with the same recursive fs
    // walk used above (test files are already excluded by sourceFiles).
    const ticketId = /BACKEND-[A-Z-]+|FE-PTR-[A-Z-]+/;
    const surfaceFiles = [...sourceFolders("pages"), ...sourceFolders("components")].flatMap(sourceFiles);
    expect(surfaceFiles.length, "expected to scan pages and components source files").toBeGreaterThan(5);
    const offenders: string[] = [];
    for (const f of surfaceFiles) {
      const body = readFileSync(f, "utf8");
      const match = body.match(ticketId);
      if (match) {
        offenders.push(`${path.relative(SRC, f)}: ${match[0]}`);
      }
    }
    expect(offenders, `internal ticket ID(s) found in user-facing UI:\n${offenders.join("\n")}`).toEqual([]);
  });

  it("stores no auth token in localStorage/sessionStorage (only preferences and open requests use storage)", () => {
    const offenders: string[] = [];
    for (const f of files) {
      const body = readFileSync(f, "utf8");
      const rel = path.relative(SRC, f);
      // sessionStorage only for the request keys of commands that have no answer yet: a random
      // key and the digest of a review, for a quarter of an hour, never the request itself.
      if (/\bsessionStorage\b/.test(body) && !rel.includes("openCommands")) {
        offenders.push(`${rel}: uses sessionStorage`);
      }
      // localStorage is allowed only for the theme preference, DataGrid view metadata,
      // the sidebar-group collapse preference, the benign first-run onboarding-complete
      // latch and the dismissed warnings reminder — each in its own module.
      if (
        /\blocalStorage\b/.test(body) &&
        !rel.includes("ThemeProvider") &&
        !rel.includes("gridViews") &&
        !rel.includes("navPreferences") &&
        !rel.includes("journeyProgress") &&
        !rel.includes("onboardingState") &&
        !rel.includes("warningsReminder") &&
        !rel.includes("pendingEndpointBindings")
      ) {
        offenders.push(`${rel}: uses localStorage outside approved metadata modules (auth state must live in an HttpOnly cookie, not web storage)`);
      }
      // Belt-and-braces: never write a token/secret into web storage.
      if (/\.setItem\([^)]*\b(token|secret|password|bearer|trst_)\b/i.test(body)) {
        offenders.push(`${rel}: writes a token/secret into web storage`);
      }
    }
    expect(offenders, `auth-in-web-storage finding(s):\n${offenders.join("\n")}`).toEqual([]);
  });
});
