import { useEffect, useState } from "react";
import { cn } from "@/lib/utils";
import { StatusBadge } from "@/components/StatusBadge";
import { riskBand } from "@/lib/statusVocab";
import { api, type RiskQuery } from "@/lib/api";

export function RiskScore({ score, showValue = true, className }: { score: number; showValue?: boolean; className?: string }) {
  const band = riskBand(score);
  return (
    <span className={cn("inline-flex items-center gap-1.5", className)}>
      <StatusBadge vocabulary="risk" value={band} />
      {showValue ? <span className="text-caption tabular-nums text-muted-foreground">{Math.round(score)}</span> : null}
    </span>
  );
}

export type RiskItem = Awaited<ReturnType<typeof api.risk>>[number];

export function useRisk(options?: RiskQuery): { loading: boolean; data: RiskItem[]; error: string | null } {
  const [state, setState] = useState<{ loading: boolean; data: RiskItem[]; error: string | null }>({ loading: true, data: [], error: null });
  const sort = options?.sort;
  const minScore = options?.minScore;
  const privilege = options?.privilege;
  const owner = options?.owner;
  useEffect(() => {
    let active = true;
    setState((current) => ({ ...current, loading: true }));
    // Wrap the call so even a synchronous throw (e.g. a missing method) becomes a
    // caught rejection instead of crashing the host page — risk is a secondary lens.
    Promise.resolve()
      .then(() => api.risk({ sort, minScore, privilege, owner }))
      .then((data) => {
        if (active) setState({ loading: false, data, error: null });
      })
      .catch((err: unknown) => {
        if (active) setState({ loading: false, data: [], error: String(err) });
      });
    return () => {
      active = false;
    };
  }, [sort, minScore, privilege, owner]);
  return state;
}

/** The server's count of every credential the query matches, not of the rows a list returns. */
export function useRiskTotal(options?: Pick<RiskQuery, "owner">): number | null {
  const [total, setTotal] = useState<number | null>(null);
  const owner = options?.owner;
  useEffect(() => {
    let active = true;
    const read = typeof api.riskRanking === "function" ? api.riskRanking : null;
    if (!read) return;
    Promise.resolve()
      .then(() => read({ owner, limit: 1 }))
      .then((list) => active && setTotal(typeof list?.total === "number" ? list.total : null))
      .catch(() => active && setTotal(null));
    return () => {
      active = false;
    };
  }, [owner]);
  return total;
}
