// The name a screen reader announces for a labelled region or group.
function accessibleLabel(element: Element): string {
  const labelledBy = element.getAttribute("aria-labelledby");
  const text = labelledBy
    ? labelledBy
        .split(/\s+/)
        .map((id) => element.ownerDocument.getElementById(id)?.textContent ?? "")
        .join(" ")
    : (element.getAttribute("aria-label") ?? "");
  return text.replace(/\s+/g, " ").trim().toLowerCase();
}

const REGIONS = "[role=region], section[aria-label], section[aria-labelledby]";

/** The names of regions and groups that have the name of a region around them:
 * a screen reader announces the same place twice, and cannot tell them apart. */
export function repeatedRegionNames(root: Element): string[] {
  return Array.from(root.querySelectorAll(`${REGIONS}, [role=group]`)).flatMap((element) => {
    const name = accessibleLabel(element);
    for (let outer = element.parentElement?.closest(REGIONS); name && outer; outer = outer.parentElement?.closest(REGIONS)) {
      if (accessibleLabel(outer) === name) return [name];
    }
    return [];
  });
}
