import { useState } from "react";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import { rolloutWords } from "./agentRolloutWords";
import type { RolloutSnapshot } from "./agentRolloutReview";

const states = ["failed", "silent", "held", "off", "newer", "upgrading", "queued"] as const;
const pageSize = 50;

type Page = { state: string; offset: number; total: number; rows: NonNullable<RolloutSnapshot["holding"]> };

// RolloutMachines counts where the fleet stands and lists, a page at a time,
// the machines that are not on the target release.
export function RolloutMachines({ campaign: c }: { campaign: RolloutSnapshot }) {
  const { t } = useTranslation();
  const words = rolloutWords(t);
  const first: Page = { state: "", offset: 0, total: c.holding_total ?? c.holding?.length ?? 0, rows: (c.holding ?? []).slice(0, pageSize) };
  const [chosen, setChosen] = useState<Page | null>(null);
  const [failed, setFailed] = useState(false);
  if (!c.machines) return null;
  const page = chosen ?? first;
  const count = (state: string) => Number(c.machines?.[state] ?? 0);
  const behind = states.reduce((sum, state) => sum + count(state), 0);
  async function show(state: string, offset: number) {
    setFailed(false);
    try {
      const out = await api.agentUpgradeCampaign({ holding_state: state, holding_offset: offset, holding_limit: pageSize });
      setChosen({ state, offset, total: out.holding_total ?? 0, rows: out.holding ?? [] });
    } catch {
      setFailed(true);
    }
  }
  return (
    <div className="grid gap-2">
      <ul className="flex flex-wrap gap-x-4 gap-y-1" aria-label={t("agents.rollout.counts")}>
        {[...states, "upgraded" as const].map(
          (state) => count(state) > 0 && <li key={state}>{t("agents.rollout.stateCount", { state: words.state(state), count: String(count(state)) })}</li>,
        )}
      </ul>
      {behind > 0 && (
        <>
          <h3 className="font-semibold">{t("agents.rollout.holding")}</h3>
          <label className="grid max-w-md gap-1">
            {t("agents.rollout.showState")}
            <Select value={page.state} onChange={(event) => void show(event.target.value, 0)}>
              <option value="">{t("agents.rollout.anyState", { count: String(behind) })}</option>
              {states.map(
                (state) =>
                  count(state) > 0 && (
                    <option key={state} value={state}>
                      {t("agents.rollout.stateCount", { state: words.state(state), count: String(count(state)) })}
                    </option>
                  ),
              )}
            </Select>
          </label>
          {failed && <p role="alert">{t("agents.rollout.pageError")}</p>}
          {page.rows.length === 0 ? (
            <p>{t("agents.rollout.noMachines")}</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <caption className="sr-only">{t("agents.rollout.holding")}</caption>
                <thead>
                  <tr className="border-b border-border">
                    {(["machine", "group", "release", "state", "why"] as const).map((column) => (
                      <th key={column} scope="col" className="py-1 pr-3 font-medium text-muted-foreground">
                        {t(`agents.rollout.column.${column}`)}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {page.rows.map((m) => (
                    <tr key={m.agent_id} className="border-b border-border align-top">
                      <th scope="row" className="py-1 pr-3 font-normal">
                        <Link className="underline" to={`/agents?agent=${encodeURIComponent(m.agent_id)}`}>
                          {m.name}
                        </Link>
                      </th>
                      <td className="py-1 pr-3">{words.ring(m.ring)}</td>
                      <td className="py-1 pr-3 font-mono text-xs">{m.version || "—"}</td>
                      <td className="py-1 pr-3">{words.state(m.state)}</td>
                      <td className="py-1 break-words">{m.reason ?? ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {page.total > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <span role="status">
                {t("agents.rollout.range", {
                  first: String(page.offset + 1),
                  last: String(page.offset + page.rows.length),
                  total: String(page.total),
                })}
              </span>
              <Button type="button" size="sm" variant="outline" disabled={page.offset === 0} onClick={() => void show(page.state, page.offset - pageSize)}>
                {t("agents.rollout.previous")}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={page.offset + page.rows.length >= page.total}
                onClick={() => void show(page.state, page.offset + pageSize)}
              >
                {t("agents.rollout.next")}
              </Button>
            </div>
          )}
        </>
      )}
    </div>
  );
}
