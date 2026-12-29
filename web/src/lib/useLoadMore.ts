import { useCallback, useEffect, useState } from "react";

interface Page<T> {
  items?: T[];
  next_cursor?: string;
}

// A list whose first page is read (and refreshed) by a query keeps the pages
// that the reader asked for after it. A new `resetKey` (a changed filter)
// drops them. A row on the first page wins over the same row on a later page.
export function useLoadMore<T>(first: Page<T> | null | undefined, resetKey: string, getId: (row: T) => string, readPage: (cursor: string) => Promise<Page<T>>) {
  const [later, setLater] = useState<{ key: string; rows: T[]; cursor: string | undefined }>({ key: resetKey, rows: [], cursor: undefined });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    setLater({ key: resetKey, rows: [], cursor: undefined });
    setError(null);
  }, [resetKey]);
  const current = later.key === resetKey ? later : { key: resetKey, rows: [] as T[], cursor: undefined };
  const firstRows = first?.items ?? [];
  const seen = new Set(firstRows.map(getId));
  const items = [...firstRows, ...current.rows.filter((row) => !seen.has(getId(row)))];
  const nextCursor = current.cursor ?? first?.next_cursor ?? "";
  const loadMore = useCallback(async () => {
    if (!nextCursor || busy) return;
    setBusy(true);
    setError(null);
    try {
      const page = await readPage(nextCursor);
      setLater((previous) => {
        const base = previous.key === resetKey ? previous : { key: resetKey, rows: [] as T[], cursor: undefined };
        return { key: resetKey, rows: [...base.rows, ...(page.items ?? [])], cursor: page.next_cursor ?? "" };
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }, [busy, nextCursor, readPage, resetKey]);
  return { items, more: nextCursor !== "", loadMore, busy, error };
}
