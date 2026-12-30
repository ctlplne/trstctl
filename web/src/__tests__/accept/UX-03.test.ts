import { describe, expect, it } from "vitest";
import { appRoutePaths, contextualRouteItems, navGroups, taskNavItems } from "@/lib/navigation";
import { everyMessage } from "@/test/everyMessage";

function basePath(to: string): string {
  return to.split("?")[0] || "/";
}

describe("UX-03 task-based navigation", () => {
  it("keeps the sidebar compact and gives each grouped destination one row", () => {
    const groupedItems = navGroups.flatMap((group) => group.items.map((item) => ({ ...item, group: group.labelKey })));
    // A row that belongs to another one shows only while that page is open, so it takes no room.
    const allSidebarItems = [...taskNavItems, ...groupedItems.filter((item) => !item.under)];

    // S-A1: the rail now shows every product surface (no contextual-only
    // routes), grouped into four question-shaped bands. Budget tracks the
    // served IA: three urgency shortcuts plus the grouped destinations.
    // C-A1 split the /platform grab-bag into three question-shaped admin
    // rows (Access / System / Editions), consciously spending two more rows
    // of rail budget to kill the DA-13 grab-bag. New ceiling: 34.
    // S-C2 split the Secrets mega-page's six workspaces into six sidebar
    // routes — consciously spending five rows of budget to kill the last
    // in-page tab strip (each row is one served workspace). New ceiling: 38.
    // H2 added one migration workspace row. The product carve adds one real
    // Trust Operations overview; moving existing routes adds no rows. Ceiling: 40.
    // F64 spends one deliberate row to separate application secret use from
    // machine-login administration. A235 spends one more on secrets projects
    // (environments, members, the owner's application view). The eight Secrets
    // rows remain task-specific. Ceiling: 42.
    // A248 spends one row on reviewed change sets: one plan-and-apply
    // workspace across profiles, issuers, targets, members and owners, which
    // belongs to none of those pages alone. Ceiling: 43. A251 spends one row
    // on agent access (bundles, grants, runs, activity) beside Access. Ceiling: 44.
    // One more row lists every identity that is no person, whatever kind it is,
    // beside the certificates' own page. Ceiling: 45. The consolidated inventory
    // keeps its own row in Core. Forest migration and ServiceNow sync stay under their existing rows. Ceiling: 46.
    // Privileged access has its own row. Inspected sites, the guided way for a firewall, has one too. Ceiling: 48. The other pages of the paid console
    // belong to a row that is there already.
    expect(allSidebarItems.length).toBeLessThanOrEqual(48);
    expect(navGroups.map((group) => everyMessage[group.labelKey].defaultMessage)).toEqual([
      "Overview",
      "Inventory",
      "Issue & automate",
      "Workload identity",
      "SSH trust",
      "Infrastructure",
      "Store & engines",
      "Access & sharing",
      "Delivery & scanning",
      "Overview",
      "Overview",
      "Detect & respond",
      "Govern & administer",
      "Infrastructure",
      "Integrate & extend",
      "Administration",
    ]);

    const registered = new Set<string>(appRoutePaths);
    const groupedRouteCounts = new Map<string, string[]>();
    for (const item of groupedItems) {
      const route = basePath(item.to);
      if (!registered.has(route)) continue;
      groupedRouteCounts.set(route, [...(groupedRouteCounts.get(route) ?? []), everyMessage[item.labelKey].defaultMessage]);
    }

    for (const [route, labels] of groupedRouteCounts) {
      expect(labels, `${route} should only have one grouped nav row`).toHaveLength(1);
    }

    // S-A1 promoted every former contextual route into the rail, so the
    // contextual list is now empty by design.
    expect(contextualRouteItems).toEqual([]);
  });
});
