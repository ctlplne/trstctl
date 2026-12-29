import type { DiscoverySource, DiscoverySourceList } from "./api-types.gen";

// Pickers and "no source of this kind" claims need every source, not the first
// page. Pages of 100 are read until the server has no next cursor.
export async function readAllDiscoverySources(read: (options: { limit: number; cursor?: string }) => Promise<DiscoverySourceList>): Promise<DiscoverySource[]> {
  const sources: DiscoverySource[] = [];
  const seen = new Set<string>();
  let cursor = "";
  do {
    const page = await read({ limit: 100, ...(cursor ? { cursor } : {}) });
    sources.push(...(page.items ?? []));
    cursor = page.next_cursor ?? "";
    if (cursor && seen.has(cursor)) throw new Error("the server returned the same page twice");
    seen.add(cursor);
  } while (cursor);
  return sources;
}
