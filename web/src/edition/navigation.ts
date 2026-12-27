// SPDX-License-Identifier: BUSL-1.1

import type { PaidNavigationEntry } from "@/edition/types";
import type { NavSpace } from "@/lib/navigation";

/** withPaidNavigation adds each entry to the end of its group. An entry for a group that is not there is a build error, not a lost link. */
export function withPaidNavigation(spaces: NavSpace[], entries: readonly PaidNavigationEntry[]): NavSpace[] {
  for (const entry of entries) {
    if (!spaces.some((space) => space.id === entry.space && space.groups.some((group) => group.labelKey === entry.group))) {
      throw new Error(`no navigation group ${entry.group} in ${entry.space} for ${entry.item.to}`);
    }
  }
  return spaces.map((space) => ({
    ...space,
    groups: space.groups.map((group) => ({
      ...group,
      items: [...group.items, ...entries.filter((entry) => entry.space === space.id && entry.group === group.labelKey).map((entry) => entry.item)],
    })),
  }));
}
