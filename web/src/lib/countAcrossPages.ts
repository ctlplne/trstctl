import { formatNumber } from "@/i18n/format";
import { translateNow } from "@/i18n/I18nProvider";

// A figure that says "none" or gives a number must have looked past the first
// page. Rows are read in pages of 100, at most 3 pages (300 rows) unless the
// caller allows more; past that the count is a lower bound and `more` says so.
export interface Counted {
  count: number;
  more: boolean;
}

export async function countManyAcrossPages<T, K extends string>(
  read: (options: { limit: number; cursor?: string }) => Promise<{ items?: T[]; next_cursor?: string }>,
  matches: Record<K, (row: T) => boolean>,
  maxPages = 3,
): Promise<Record<K, Counted>> {
  const keys = Object.keys(matches) as K[];
  const counts = Object.fromEntries(keys.map((key) => [key, 0])) as Record<K, number>;
  let more = false;
  let cursor = "";
  for (let page = 0; page < maxPages; page += 1) {
    const result = await read({ limit: 100, ...(cursor ? { cursor } : {}) });
    for (const key of keys) counts[key] += (result.items ?? []).filter(matches[key]).length;
    cursor = result.next_cursor ?? "";
    if (!cursor) break;
    more = page === maxPages - 1;
  }
  return Object.fromEntries(keys.map((key) => [key, { count: counts[key], more }])) as Record<K, Counted>;
}

export async function countAcrossPages<T>(
  read: (options: { limit: number; cursor?: string }) => Promise<{ items?: T[]; next_cursor?: string }>,
  matches: (row: T) => boolean,
  maxPages = 3,
): Promise<Counted> {
  return (await countManyAcrossPages(read, { rows: matches }, maxPages)).rows;
}

/** "2,000 or more" for a lower bound, the plain number otherwise. */
export function countPhrase(counted: Counted): string {
  const number = formatNumber(counted.count);
  return counted.more ? translateNow("common.countOrMore", { count: number }) : number;
}

/** A short form for a figure tile: "2,000+". */
export function countTile(counted: Counted): string | number {
  return counted.more ? `${formatNumber(counted.count)}+` : counted.count;
}

/** The rows of a list that is short by nature (what needs attention now), read
 *  page by page; `more` says the cap cut it. */
export async function readRows<T>(
  read: (options: { limit: number; cursor?: string }) => Promise<{ items?: T[]; next_cursor?: string }>,
  maxPages = 20,
): Promise<{ items: T[]; more: boolean }> {
  const items: T[] = [];
  let cursor = "";
  for (let page = 0; page < maxPages; page += 1) {
    const result = await read({ limit: 100, ...(cursor ? { cursor } : {}) });
    items.push(...(result.items ?? []));
    cursor = result.next_cursor ?? "";
    if (!cursor) return { items, more: false };
  }
  return { items, more: true };
}

/** Every row, or null when the list is longer than the cap: a caller that
 *  decides "nothing failed" from the rows must not decide from some of them. */
export async function readRowsWithinCap<T>(
  read: (options: { limit: number; cursor?: string }) => Promise<{ items?: T[]; next_cursor?: string }>,
  maxPages = 20,
): Promise<{ items: T[] } | null> {
  const items: T[] = [];
  let cursor = "";
  for (let page = 0; page < maxPages; page += 1) {
    const result = await read({ limit: 100, ...(cursor ? { cursor } : {}) });
    items.push(...(result.items ?? []));
    cursor = result.next_cursor ?? "";
    if (!cursor) return { items };
  }
  return null;
}
