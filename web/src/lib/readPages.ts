/** What a read of several pages brought, and a cursor when records were left unread. */
export interface PagedRead<T> {
  items: T[];
  next_cursor?: string;
}

/** Reads a list in pages of 100, up to maxPages. The server lists by identifier, not by time, so the first
 * page is no sample of the newest records; a count by week needs all of them, or must say it has not read all. */
export async function readPages<T>(
  read: (options: { limit: number; cursor?: string }) => Promise<{ items?: T[]; next_cursor?: string }>,
  maxPages = 10,
): Promise<PagedRead<T>> {
  const items: T[] = [];
  let cursor = "";
  for (let page = 0; page < maxPages; page += 1) {
    const result = await read({ limit: 100, ...(cursor ? { cursor } : {}) });
    items.push(...(result.items ?? []));
    cursor = result.next_cursor ?? "";
    if (!cursor) return { items };
  }
  return { items, next_cursor: cursor };
}
