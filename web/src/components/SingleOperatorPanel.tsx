// SPDX-License-Identifier: BUSL-1.1

import { useState } from "react";
import { api, type SingleOperator } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { translateNow } from "@/i18n/I18nProvider";
import { formatDateTime } from "@/i18n/format";
import { useCan } from "@/components/rbac";
import { singleOperatorQueryKey } from "@/components/SingleOperatorApproval";
import { SingleOperatorTurnOn } from "@/components/SingleOperatorTurnOn";
import { Button } from "@/components/ui/button";
import { who } from "@/lib/people";

function kindStatus(kind: NonNullable<SingleOperator["kinds"]>[number]): string {
  if (kind.may_approve_alone) return translateNow("singleOperator.kinds.alone");
  if (kind.others_who_decide.length > 0) return translateNow("singleOperator.kinds.others", { names: kind.others_who_decide.join(", ") });
  return translateNow(kind.you_can_decide ? "singleOperator.kinds.onlyYou" : "singleOperator.kinds.notYou");
}

// The tenant's single-operator mode: the only operator may approve their own
// requests while nobody else can operate the tenant. Reading needs access:read;
// changing it needs the administrator permission, and the server refuses it
// under regulated governance (the read then says it is not available).
export function SingleOperatorPanel() {
  const isAdministrator = useCan("*");
  const queryClient = useQueryClient();
  const setting = useApiQuery(singleOperatorQueryKey, () => api.singleOperator());
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  if (typeof api.singleOperator !== "function") return null;
  const s: SingleOperator | undefined = setting.data ?? undefined;

  const change = async (enabled: boolean, reason = "") => {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      await api.putSingleOperator({ enabled, ...(reason ? { reason } : {}), edit_revision: s?.edit_revision }, newIdempotencyKey());
      setMessage(translateNow(enabled ? "singleOperator.changed.on" : "singleOperator.changed.off"));
      void queryClient.invalidateQueries({ queryKey: singleOperatorQueryKey });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const unavailable = Boolean(s && !s.available);
  return (
    <section aria-labelledby="single-operator-heading" className="ui-panel space-y-2 p-comfortable">
      <h2 id="single-operator-heading" className="text-title font-semibold">
        {translateNow("singleOperator.heading")}
      </h2>
      <p className="text-caption text-muted-foreground">{translateNow("singleOperator.intro")}</p>
      {setting.error ? (
        <p role="alert" className="text-sm text-risk-critical">
          {String(setting.error)}
        </p>
      ) : null}
      {s ? <p className="text-sm font-medium">{translateNow(s.enabled ? "singleOperator.state.on" : "singleOperator.state.off")}</p> : null}
      {unavailable ? <p className="text-sm">{translateNow("singleOperator.unavailable")}</p> : null}
      {s?.enabled && s.available && s.sole_operator_standing === false ? <p className="text-sm">{translateNow("singleOperator.noStanding")}</p> : null}
      {s ? (
        <p className="text-caption text-muted-foreground">
          {s.configured && s.set_at
            ? translateNow("singleOperator.setBy", { who: who(s.set_by, s.set_by_person) || "?", at: formatDateTime(s.set_at) })
            : translateNow("singleOperator.neverSet")}
        </p>
      ) : null}
      {s?.guidance ? <p className="text-caption text-muted-foreground">{s.guidance}</p> : null}
      {s?.kinds?.length ? (
        <div>
          <h3 className="text-sm font-medium">{translateNow("singleOperator.kinds.heading")}</h3>
          <ul className="text-caption text-muted-foreground">
            {s.kinds.map((kind) => (
              <li key={kind.kind}>
                <span className="font-medium">{kind.title}</span>: {kindStatus(kind)}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {s && isAdministrator && s.enabled ? (
        <Button type="button" variant="outline" disabled={busy} onClick={() => void change(false)}>
          {translateNow("singleOperator.turnOff")}
        </Button>
      ) : null}
      {s && isAdministrator && !s.enabled ? (
        <SingleOperatorTurnOn policy={s} busy={busy} disabled={unavailable} onConfirm={(reason) => change(true, reason)} />
      ) : null}
      {s && !isAdministrator ? <p className="text-caption text-muted-foreground">{translateNow("singleOperator.adminOnly")}</p> : null}
      {message ? (
        <p role="status" className="text-caption text-success">
          {message}
        </p>
      ) : null}
      {error ? (
        <p role="alert" className="text-caption text-risk-critical">
          {error}
        </p>
      ) : null}
    </section>
  );
}
