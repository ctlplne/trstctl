// SPDX-License-Identifier: BUSL-1.1

import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { AppRoutes } from "@/App";
import { withPaidNavigation } from "@/edition/navigation";
import { RbacProvider } from "@/components/rbac";
import { AppQueryProvider } from "@/lib/query";
import * as transport from "@/lib/apiTransport";
import { appRoutePaths, consoleRoutePaths, navSpaces, permissionAnyForPath } from "@/lib/navigation";
import { consoleEdition, coreSourceRoot, seamEntry, tsconfigFile } from "../../edition.mjs";
import { findPaidContent, paidSentences } from "../../scripts/check-core-console.mjs";

vi.mock("@paid-console", () => import("@/edition/core"));
vi.mock("@/auth/AuthProvider", () => ({
  useAuth: () => ({ user: { permissions: [] }, loading: false, preview: true }),
}));
vi.mock("@/components/AuthenticatedShell", async () => {
  const { Outlet } = await import("react-router-dom");
  return { AuthenticatedShell: () => <Outlet /> };
});

async function pageAt(address: string) {
  const view = render(
    <MemoryRouter initialEntries={[address]}>
      <AppRoutes />
    </MemoryRouter>,
  );
  await screen.findByText("There is no page here");
  const html = view.container.innerHTML;
  cleanup();
  return html;
}

describe("the console without the paid screens", () => {
  afterEach(cleanup);

  it("answers the address of a missing page like any address that does not exist", async () => {
    expect(await pageAt("/provider")).toBe(await pageAt("/no-such-page"));
  });

  it("decides the edition from the folder and the switch", () => {
    const here = coreSourceRoot;
    const gone = path.join(coreSourceRoot, "no-such-folder");
    expect(consoleEdition({}, here)).toBe("official");
    expect(consoleEdition({}, gone)).toBe("core");
    expect(consoleEdition({ TRSTCTL_CONSOLE_EDITION: "core" }, here)).toBe("core");
    expect(() => consoleEdition({ TRSTCTL_CONSOLE_EDITION: "official" }, gone)).toThrow(/ee\/web\/src/);
    expect(() => consoleEdition({ TRSTCTL_CONSOLE_EDITION: "Core" }, here)).toThrow(/must be/);
    expect(seamEntry("core")).toBe(path.join(coreSourceRoot, "edition", "core.ts"));
    expect(path.basename(tsconfigFile({ build: true, edition: "core" }))).toBe("tsconfig.build.core.json");
    expect(path.basename(tsconfigFile({ edition: "official" }))).toBe("tsconfig.json");
  });

  it("lets no Core file import a paid file", () => {
    const offenders = (readdirSync(coreSourceRoot, { recursive: true }) as string[])
      .filter((name) => /\.(ts|tsx)$/.test(name))
      .filter((name) => /(?:\bfrom|\bimport)\s*\(?\s*["'](?:[^"']*\/)?ee\//.test(readFileSync(path.join(coreSourceRoot, name), "utf8")));
    expect(offenders).toEqual([]);
  });

  it("finds paid content in a build result by where it came from", () => {
    const dist = mkdtempSync(path.join(tmpdir(), "console-result-"));
    try {
      mkdirSync(path.join(dist, "assets"));
      writeFileSync(path.join(dist, "assets", "page.js"), 'const key="paid.title";');
      writeFileSync(path.join(dist, "assets", "page.js.map"), "{}");
      const sentences = paidSentences([{ key: "paid.title", value: "Short" }], [{ key: "core.title", value: "Provider" }]);
      const report = { edition: "core", styleSources: ["ee/web/src"], outputs: { "assets/page.js": ["ee/web/src/pages/Paid.tsx"] } };
      const problems = findPaidContent(report, dist, sentences).join("\n");
      expect(problems).toContain("was built from ee/web/src/pages/Paid.tsx");
      expect(problems).toContain("styles were generated from ee/web/src");
      expect(problems).toContain('holds the paid sentence "paid.title"');
      expect(problems).toContain("did not report where it came from");
      expect(problems).toContain("ships no source maps");
      writeFileSync(path.join(dist, "assets", "page.js"), 'const word="Provider";');
      rmSync(path.join(dist, "assets", "page.js.map"));
      expect(findPaidContent({ edition: "core", styleSources: [], outputs: { "assets/page.js": ["web/src/pages/Dashboard.tsx"] } }, dist, sentences)).toEqual(
        [],
      );
    } finally {
      rmSync(dist, { recursive: true, force: true });
    }
  });

  it("adds a paid entry to the end of its group, and refuses a group that is not there", () => {
    const item = { to: "/paid", labelKey: "nav.item.dashboard", icon: "dashboard", mode: "real", featureIds: [] } as const;
    const space = navSpaces[0];
    const [first] = withPaidNavigation(navSpaces, [{ space: space.id, group: space.groups[0].labelKey, item: { ...item, featureIds: [] } }]);
    expect(first.groups[0].items.map((entry) => entry.to)).toEqual([...space.groups[0].items.map((entry) => entry.to), "/paid"]);
    expect(() => withPaidNavigation(navSpaces, [{ space: space.id, group: "nav.space.home", item: { ...item, featureIds: [] } }])).toThrow(
      /no navigation group/,
    );
    const group = space.groups[0];
    const [below] = withPaidNavigation(navSpaces, [{ space: space.id, group: group.labelKey, item: { ...item, under: group.items[0].to, featureIds: [] } }]);
    expect(below.groups[0].items.slice(0, 2).map((entry) => entry.to)).toEqual([group.items[0].to, "/paid"]);
    expect(() => withPaidNavigation(navSpaces, [{ space: space.id, group: group.labelKey, item: { ...item, under: "/gone", featureIds: [] } }])).toThrow(
      /no row \/gone/,
    );
  });
});

const coreWorkflows = [
  ["/estate", "Several installations", "estate:read", "/api/v1/estate/picture"],
  ["/adcs-forests", "Forest migration", "discovery:read", "/api/v1/adcs-forests/forests"],
  ["/cmdb-sync", "ServiceNow sync", "connectors:read", "/api/v1/cmdb-sync/instances"],
] as const;

function openWorkflow(address: string, permissions: string[]) {
  render(
    <MemoryRouter initialEntries={[address]}>
      <AppQueryProvider>
        <RbacProvider permissions={permissions}>
          <AppRoutes />
        </RbacProvider>
      </AppQueryProvider>
    </MemoryRouter>,
  );
}

describe("Core workflows with no paid screens or license", () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it.each(coreWorkflows)("opens %s once and asks the server only for the reader’s data", async (address, heading, permission, endpoint) => {
    expect(appRoutePaths).toContain(address);
    expect(consoleRoutePaths.filter((path) => path === address)).toHaveLength(1);
    const entries = navSpaces.flatMap((space) => space.groups.flatMap((group) => group.items)).filter((item) => item.to === address);
    expect(entries).toHaveLength(1);
    const parent = address === "/adcs-forests" ? "/migration" : address === "/cmdb-sync" ? "/connectors" : undefined;
    expect(entries[0].under).toBe(parent);
    expect(permissionAnyForPath(address)).toEqual([permission]);
    const read = vi.spyOn(transport, "req").mockResolvedValue({
      items: [],
      total: { items: 0, certificates: 0, keys: 0, at_risk: 0, quantum_vulnerable: 0, unknown_algorithm: 0, conflicts: 0 },
      groups: [],
      not_covered: [],
    });
    const write = vi.spyOn(transport, "mutate").mockRejectedValue(new Error("Unexpected change"));
    openWorkflow(address, [permission]);
    expect(await screen.findByRole("heading", { name: heading, level: 1 })).toBeVisible();
    await waitFor(() => expect(read.mock.calls.some(([path]) => path.startsWith(endpoint))).toBe(true));
    expect(read.mock.calls.every(([path]) => path.startsWith("/api/v1" + address + "/"))).toBe(true);
    expect(write).not.toHaveBeenCalled();
    expect(screen.queryByText(/Enterprise license/i)).toBeNull();
  });

  it.each(coreWorkflows)("refuses a direct visit to %s without its read permission", async (address, heading, permission) => {
    const read = vi.spyOn(transport, "req").mockResolvedValue({ items: [] });
    openWorkflow(address, []);
    expect(await screen.findByText("Permission denied")).toBeVisible();
    expect(screen.getByRole("heading", { name: heading, level: 1 })).toBeVisible();
    expect(screen.getByRole("alert")).toHaveTextContent(permission);
    expect(read).not.toHaveBeenCalled();
  });
});
