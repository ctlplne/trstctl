import { useMemo, useState } from "react";
import { useInfiniteQuery, useQueryClient, type InfiniteData } from "@tanstack/react-query";
import type { DataGridSort } from "@/components/DataGrid";
import { api, type DiscoveryFinding, type DiscoveryFindingList, type DiscoveryFindingListOptions } from "@/lib/api";

function findingOrder(sort?: DataGridSort): DiscoveryFindingListOptions["order"] {
  if (sort?.columnId === "reference") return sort.direction === "asc" ? "ref_asc" : "ref_desc";
  if (sort?.columnId === "risk") return sort.direction === "asc" ? "risk_asc" : "risk_desc";
}

// A cursor belongs to one actor, filter scope and order. Late pages stay on
// their original query, even when a saved view changes order mid-request.
export function useDiscoveryFindings(scope: readonly unknown[], runId: string, fingerprint: string, findingId: string | null = null) {
  const client = useQueryClient();
  const [sort, setSort] = useState<DataGridSort>();
  const order = findingOrder(sort);
  const prefix = ["discovery-findings", ...scope];
  const result = useInfiniteQuery({
    queryKey: [...prefix, { runId, fingerprint, findingId, order }],
    enabled: findingId !== "",
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) =>
      api.discoveryFindings({
        limit: 50,
        ...(findingId ? { id: findingId } : {}),
        ...(runId ? { runId } : {}),
        ...(fingerprint ? { fingerprint } : {}),
        ...(order ? { order } : {}),
        ...(pageParam ? { cursor: pageParam } : {}),
      }),
    getNextPageParam: (page) => (findingId === null ? page.next_cursor || undefined : undefined),
    retry: false,
    staleTime: 0,
  });
  const findings = useMemo(() => {
    // A cached alert record must not remain actionable after the server denies a refresh.
    if (findingId !== null && result.error) return [];
    const rows = new Map<string, DiscoveryFinding>();
    for (const page of result.data?.pages ?? []) {
      for (const row of page.items ?? []) {
        if (findingId && row.id !== findingId) continue;
        if (!runId || row.run_id === runId) rows.set(row.id, row);
      }
    }
    return [...rows.values()];
  }, [result.data, result.error, runId, findingId]);

  return {
    findings,
    sort,
    setSort,
    loading: findingId !== "" && result.isPending,
    busy: result.isFetching,
    more: result.hasNextPage,
    error: result.error,
    refresh: findingId === "" ? () => Promise.resolve() : result.refetch,
    loadMore: () => {
      if (!result.isFetching && result.hasNextPage) void result.fetchNextPage({ cancelRefetch: false });
    },
    update: async (updated: DiscoveryFinding) => {
      await client.cancelQueries({ queryKey: prefix });
      client.setQueriesData<InfiniteData<DiscoveryFindingList>>(
        { queryKey: prefix },
        (data) =>
          data && {
            ...data,
            pages: data.pages.map((page) => ({ ...page, items: page.items.map((row) => (row.id === updated.id ? updated : row)) })),
          },
      );
      await client.invalidateQueries({ queryKey: prefix, refetchType: "none" });
    },
  };
}
