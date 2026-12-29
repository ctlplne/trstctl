// SPDX-License-Identifier: BUSL-1.1

import type { PaidNavigationEntry } from "@/edition/types";
import type { NavSpace } from "@/lib/navigation";

/**
 * withPaidNavigation adds each entry to its group: below the row it belongs to, or at the end.
 * An entry for a group or a row that is not there is a build error, not a lost link.
 */
export function withPaidNavigation(spaces: NavSpace[], entries: readonly PaidNavigationEntry[]): NavSpace[] {
  for (const { space, group, item } of entries) {
    const joined = spaces.find((candidate) => candidate.id === space)?.groups.find((candidate) => candidate.labelKey === group);
    if (!joined) throw new Error(`no navigation group ${group} in ${space} for ${item.to}`);
    if (item.under && !joined.items.some((row) => row.to === item.under)) throw new Error(`no row ${item.under} in ${group} for ${item.to}`);
  }
  return spaces.map((space) => ({
    ...space,
    groups: space.groups.map((group) => {
      const joining = entries.filter((entry) => entry.space === space.id && entry.group === group.labelKey).map((entry) => entry.item);
      return {
        ...group,
        items: [...group.items.flatMap((row) => [row, ...joining.filter((item) => item.under === row.to)]), ...joining.filter((item) => !item.under)],
      };
    }),
  }));
}
