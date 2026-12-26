import { useState } from "react";
import { Button } from "@/components/ui/button";
import { translateNow as t, useTranslation } from "@/i18n/I18nProvider";
import { api, newIdempotencyKey, type ExternalCA, type ExternalCACheck } from "@/lib/api";

/** Checks one configured CA. A check asks the CA and issues nothing. */
export function CACheck({ id, name, onChecked }: { id: string; name: string; onChecked?: () => void }) {
  const [state, setState] = useState<{ busy: boolean; result?: ExternalCACheck; error?: string }>({ busy: false });
  async function check() {
    setState({ busy: true });
    try {
      setState({ busy: false, result: await api.checkExternalCA(id, newIdempotencyKey()) });
      onChecked?.();
    } catch (err) {
      setState({ busy: false, error: err instanceof Error ? err.message : String(err) });
    }
  }
  return (
    <div className="grid gap-2">
      <Button
        type="button"
        size="sm"
        variant="outline"
        className="justify-self-start"
        disabled={state.busy}
        onClick={() => void check()}
        aria-label={t("caCheck.actionFor", { name })}
      >
        {t(state.busy ? "caCheck.running" : "caCheck.action")}
      </Button>
      {state.error && <p role="alert">{t("caCheck.failed", { reason: state.error })}</p>}
      {state.result && (
        <div role="status" className="grid gap-1 text-sm">
          <p className={state.result.ok ? "text-status-success" : "text-status-warning"}>{t(state.result.ok ? "caCheck.passed" : "caCheck.problem")}</p>
          <ul className="list-disc pl-5">
            {state.result.steps.map((step) => (
              <li key={step.name}>
                {t(step.ok ? "caCheck.stepOk" : "caCheck.stepFail", { name: step.name })} {step.detail}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function abilities(ca: ExternalCA): string {
  const list = [ca.issues && t("caList.issue"), ca.renews && t("caList.renew"), ca.revokes && t("caList.revoke"), ca.reads_status && t("caList.status")].filter(
    Boolean,
  );
  return list.join(", ");
}

function lastAnswer(ca: ExternalCA, formatDateTime: (value: string) => string): string {
  const last = ca.last_answer;
  if (!last) return t("caList.never");
  const at = formatDateTime(last.at);
  if (last.to === "check") return t(last.ok ? "caList.checkOk" : "caList.checkFailed", { at, reason: last.reason ?? "" });
  return t(last.ok ? "caList.orderOk" : "caList.orderFailed", { at, reason: last.reason ?? "" });
}

/** The connected CAs: what trstctl can do with each and when it last answered. */
export function ConnectedCAs({ cas, canCheck, onChecked }: { cas: ExternalCA[]; canCheck: boolean; onChecked: () => void }) {
  const { formatDateTime } = useTranslation();
  if (cas.length === 0) return null;
  return (
    <section aria-labelledby="connected-cas-heading" className="ui-panel overflow-x-auto">
      <h2 id="connected-cas-heading" className="px-3 py-2 text-title font-semibold">
        {t("caList.title")}
      </h2>
      <table className="ui-table min-w-240">
        <thead>
          <tr>
            <th scope="col">{t("caList.name")}</th>
            <th scope="col">{t("caList.abilities")}</th>
            <th scope="col">{t("caList.lastAnswer")}</th>
            {canCheck && <th scope="col">{t("caCheck.action")}</th>}
          </tr>
        </thead>
        <tbody>
          {cas.map((ca) => (
            <tr key={ca.id} className="align-top">
              <td className="font-medium">
                {ca.name} <code className="block text-xs text-muted-foreground">{ca.id}</code>
              </td>
              <td>{abilities(ca)}</td>
              <td className="max-w-md">{lastAnswer(ca, formatDateTime)}</td>
              {canCheck && (
                <td>
                  <CACheck id={ca.id} name={ca.name} onChecked={onChecked} />
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
