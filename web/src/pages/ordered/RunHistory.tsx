import { useState } from "react";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { apiProblemMessage } from "@/lib/apiProblem";
import type { OrderedRolloutRun } from "@/lib/api-types.gen";
import { downloadText } from "@/lib/downloadText";
import { orderedRolloutsApi } from "@/lib/orderedRolloutsApi";
import { stepWords } from "@/lib/orderedRolloutView";
import { Command, Panel } from "./Parts";

export function RunHistory({ runs }: { runs: OrderedRolloutRun[] }) {
  const { t, formatDateTime } = useTranslation();
  const [error, setError] = useState("");
  async function save(name: string, read: () => Promise<unknown>) {
    setError("");
    try {
      downloadText(name, JSON.stringify(await read()), "application/json");
    } catch (cause) {
      setError(apiProblemMessage(cause, t("rollout.history.failed")));
    }
  }
  return (
    <Panel id="rollout-history" title={t("rollout.history.title")}>
      {runs.length === 0 ? <p className="text-sm">{t("rollout.history.empty")}</p> : null}
      <ul className="grid gap-2 text-sm">
        {runs.map((run) => (
          <li key={run.id} className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2">
            <span className="wrap-anywhere">
              {t("rollout.history.run", {
                started: formatDateTime(run.started_at ?? ""),
                step: stepWords[run.step] ? t(stepWords[run.step]) : run.step,
              })}{" "}
              {run.why}
            </span>
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-auto py-1 text-start whitespace-normal"
              onClick={() => void save(`rollout-run-${run.id}.json`, () => orderedRolloutsApi.record(run.id))}
            >
              {t("rollout.history.download", { started: formatDateTime(run.started_at ?? "") })}
            </Button>
          </li>
        ))}
      </ul>
      {runs.length > 0 ? (
        <>
          <p className="max-w-3xl text-sm text-muted-foreground">{t("rollout.history.verifyHelp")}</p>
          <div>
            <Button type="button" size="sm" variant="ghost" onClick={() => void save("audit-keys.json", orderedRolloutsApi.verificationKeys)}>
              {t("rollout.history.keys")}
            </Button>
          </div>
          <Command
            label={{ key: "rollout.history.command" }}
            line="trstctl-cli ordered-rollouts verify-record --record rollout-run.json --audit-jwks audit-keys.json"
          />
        </>
      ) : null}
      {error ? (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      ) : null}
    </Panel>
  );
}
