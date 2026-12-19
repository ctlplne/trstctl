import { useState } from "react";
import { useApiQuery } from "@/lib/query";

// Re-read the page on return. An earlier decision can remove the last row
// from this page, so keep the way back independent of the current result.
export function useOwnershipPage<T extends { next_cursor?: string }>(name: string, load: (page: { limit: number; cursor?: string }) => Promise<T>) {
  const [history, setHistory] = useState<string[]>([]);
  const cursor = history.at(-1);
  const query = useApiQuery([name, "page", cursor ?? ""], () => load({ limit: 25, cursor }));
  const next = query.data?.next_cursor;
  return {
    ...query,
    number: history.length + 1,
    previous: history.length ? () => setHistory(history.slice(0, -1)) : undefined,
    next: next && !history.includes(next) ? () => setHistory([...history, next]) : undefined,
  };
}
