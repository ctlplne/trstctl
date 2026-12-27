// SPDX-License-Identifier: BUSL-1.1

import { useState, type ReactNode } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { api, type NHIInventoryItem, type Owner } from "@/lib/api";
import { hasPermission } from "@/lib/access";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { useRetryKey } from "@/lib/useRetryKey";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { PageHeader } from "@/components/PageHeader";
import { Dialog } from "@/components/Dialog";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { BrokerAgentActions } from "@/pages/identities/BrokerAgentActions";

/** The rows the page reads. A larger inventory is named above the list. */
const rowLimit = 2000;

/** The records that can be ended here, with the right that it takes. */
const endingRight: Record<string, string> = { access_api_token: "access:write", broker_agent: "access:write", workload_api: "certs:revoke" };

const kindKeys: Record<string, MessageKey> = {
  agent: "allIdentities.kind.agent",
  api_key: "allIdentities.kind.apiKey",
  certificate: "allIdentities.kind.certificate",
  secret: "allIdentities.kind.secret",
  ssh_key: "allIdentities.kind.sshKey",
  token: "allIdentities.kind.token",
  workload_identity: "allIdentities.kind.workload",
  privileged_account: "allIdentities.kind.privilegedAccount",
  service_account: "allIdentities.kind.serviceAccount",
};

export function AllIdentities() {
  const { t, formatDateTime } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const inventory = useApiQuery(["nhi-inventory", "all"], () => api.nhiInventory({ limit: rowLimit }));
  const owners = useApiQuery(["owners"], () => api.owners());
  const [kind, setKind] = useState("");
  const [owner, setOwner] = useState("");
  const [unusedSince, setUnusedSince] = useState("");
  const [selected, setSelected] = useState<{ item: NHIInventoryItem; action: "owner" | "retire" | "manage" } | null>(null);

  const items = inventory.data?.items ?? [];
  const ownerName = (id?: string) => owners.data?.find((candidate: Owner) => candidate.id === id)?.name ?? id ?? "";
  const kindName = (value: string) => (kindKeys[value] ? t(kindKeys[value]) : value);
  const since = unusedSince ? Date.parse(`${unusedSince}T00:00:00Z`) : null;
  const matching = items.filter(
    (item) =>
      (!kind || item.kind === kind) &&
      (!owner || (owner === "missing" ? !item.owner_id : item.owner_id === owner)) &&
      (since === null || item.last_used === "never" || (item.last_used_at !== undefined && Date.parse(item.last_used_at) < since)),
  );
  // Asked for what is unused, what was never used comes first.
  const shown = since === null ? matching : [...matching].sort((a, b) => Number(b.last_used === "never") - Number(a.last_used === "never"));
  const lastUsed = (item: NHIInventoryItem) => {
    if (item.last_used_at) return formatDateTime(item.last_used_at);
    return item.last_used === "never" ? t("allIdentities.never") : t("allIdentities.notRecorded");
  };
  const mayEnd = (item: NHIInventoryItem) => item.source in endingRight && hasPermission(user, endingRight[item.source]);
  const done = async () => {
    setSelected(null);
    await queryClient.invalidateQueries({ queryKey: ["nhi-inventory"] });
  };

  return (
    <section aria-labelledby="all-identities-heading" className="grid min-w-0 gap-6">
      <PageHeader titleId="all-identities-heading" title={t("allIdentities.title")} description={t("allIdentities.answer")} />
      <div className="grid gap-3 sm:grid-cols-3">
        <Field label={t("allIdentities.filter.kind")}>
          {(control) => (
            <Select {...control} value={kind} onChange={(event) => setKind(event.target.value)}>
              <option value="">{t("allIdentities.filter.anyKind")}</option>
              {[...new Set(items.map((item) => item.kind))].sort().map((value) => (
                <option key={value} value={value}>
                  {kindName(value)}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t("allIdentities.filter.owner")}>
          {(control) => (
            <Select {...control} value={owner} onChange={(event) => setOwner(event.target.value)}>
              <option value="">{t("allIdentities.filter.anyOwner")}</option>
              <option value="missing">{t("allIdentities.ownerMissing")}</option>
              {(owners.data ?? []).map((candidate: Owner) => (
                <option key={candidate.id} value={candidate.id}>
                  {candidate.name}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t("allIdentities.filter.unusedSince")} description={t("allIdentities.filter.unusedHelp")}>
          {(control) => <Input {...control} type="date" value={unusedSince} onChange={(event) => setUnusedSince(event.target.value)} />}
        </Field>
      </div>
      {inventory.loading && <LoadingState>{t("allIdentities.loading")}</LoadingState>}
      {inventory.error ? <ErrorState title={t("allIdentities.readFailed")}>{inventory.error}</ErrorState> : null}
      {inventory.data && (
        <>
          <p role="status" className="text-sm text-muted-foreground">
            {t("allIdentities.count", { shown: String(shown.length), total: String(inventory.data.items_total ?? items.length) })}
          </p>
          {inventory.data.notice ? <p className="text-sm">{inventory.data.notice}</p> : null}
          <div className="ui-panel min-w-0 overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr>
                  {(["name", "kind", "owner", "may", "lastUsed", "endsBy", "actions"] as const).map((column) => (
                    <th key={column} scope="col" className="p-2 font-semibold">
                      {t(`allIdentities.column.${column}` as MessageKey)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {shown.map((item) => (
                  <tr key={item.id} className="border-t border-border align-top">
                    <th scope="row" className="p-2 font-medium wrap-anywhere">
                      {item.display_name}
                      <span className="block text-caption text-muted-foreground">{item.status}</span>
                    </th>
                    <td className="p-2">{kindName(item.kind)}</td>
                    <td className="p-2">
                      {item.owner_id ? ownerName(item.owner_id) : <span className="text-status-warning">{t("allIdentities.ownerMissing")}</span>}
                    </td>
                    <td className="p-2 wrap-anywhere">{(item.may ?? []).join(", ") || t("allIdentities.notRecorded")}</td>
                    <td className="p-2">{lastUsed(item)}</td>
                    <td className="p-2">{item.ends_by}</td>
                    <td className="p-2">
                      <div className="flex flex-wrap gap-2">
                        {hasPermission(user, "owners:write") && (
                          <RowButton label={t("allIdentities.action.owner")} name={item.display_name} onClick={() => setSelected({ item, action: "owner" })} />
                        )}
                        {mayEnd(item) && item.source === "broker_agent" && (
                          <RowButton
                            label={t("allIdentities.action.manage")}
                            name={item.display_name}
                            onClick={() => setSelected({ item, action: "manage" })}
                          />
                        )}
                        {mayEnd(item) && item.source !== "broker_agent" && item.status !== "revoked" && (
                          <RowButton
                            label={t(item.status === "held" ? "allIdentities.action.release" : "allIdentities.action.retire")}
                            name={item.display_name}
                            onClick={() => setSelected({ item, action: "retire" })}
                          />
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      {selected?.action === "owner" && (
        <ActionDialog title={t("allIdentities.owner.title", { name: selected.item.display_name })} onClose={() => setSelected(null)}>
          <OwnerForm item={selected.item} owners={owners.data ?? []} onDone={done} />
        </ActionDialog>
      )}
      {selected?.action === "retire" && (
        <ActionDialog title={t("allIdentities.retire.title", { name: selected.item.display_name })} onClose={() => setSelected(null)}>
          <RetireForm item={selected.item} lastUsed={lastUsed(selected.item)} onDone={done} />
        </ActionDialog>
      )}
      {selected?.action === "manage" && (
        <ActionDialog title={t("allIdentities.agent.title", { name: selected.item.display_name })} onClose={() => setSelected(null)}>
          <BrokerAgentActions agentID={selected.item.ref ?? selected.item.display_name} onDone={done} />
        </ActionDialog>
      )}
    </section>
  );
}

function RowButton({ label, name, onClick }: { label: string; name: string; onClick: () => void }) {
  return (
    <Button type="button" size="sm" variant="outline" aria-label={translateNow("allIdentities.rowAction", { action: label, name })} onClick={onClick}>
      {label}
    </Button>
  );
}

function ActionDialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  return (
    <Dialog
      open
      onClose={onClose}
      titleId="all-identities-dialog-heading"
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative grid max-h-[calc(100vh-2rem)] w-full max-w-xl gap-4 overflow-y-auto rounded-panel border border-border bg-card p-5 shadow-elevation2"
    >
      <h2 id="all-identities-dialog-heading" className="text-title font-semibold">
        {title}
      </h2>
      {children}
      <Button type="button" variant="ghost" onClick={onClose}>
        {translateNow("allIdentities.close")}
      </Button>
    </Dialog>
  );
}

function OwnerForm({ item, owners, onDone }: { item: NHIInventoryItem; owners: Owner[]; onDone: () => Promise<void> }) {
  const { t } = useTranslation();
  const submitKey = useRetryKey();
  const [ownerID, setOwnerID] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <form
      className="grid gap-3"
      onSubmit={async (event) => {
        event.preventDefault();
        setBusy(true);
        setError(null);
        const input = { owner_id: ownerID, inventory_ids: [item.id], reason: reason.trim() };
        try {
          await api.assignOwnership(input, submitKey.keyFor(input));
          await onDone();
        } catch (err) {
          setError(err instanceof Error ? err.message : String(err));
          setBusy(false);
        }
      }}
    >
      <Field label={t("allIdentities.filter.owner")} required>
        {(control) => (
          <Select {...control} value={ownerID} onChange={(event) => setOwnerID(event.target.value)}>
            <option value="">{t("allIdentities.owner.choose")}</option>
            {owners.map((candidate) => (
              <option key={candidate.id} value={candidate.id}>
                {candidate.name}
              </option>
            ))}
          </Select>
        )}
      </Field>
      <Field label={t("allIdentities.reason")} required>
        {(control) => <Input {...control} value={reason} onChange={(event) => setReason(event.target.value)} />}
      </Field>
      {error && <p role="alert">{error}</p>}
      <Button type="submit" disabled={busy || !ownerID || !reason.trim()}>
        {t("allIdentities.owner.save")}
      </Button>
    </form>
  );
}

/** Retiring shows what still uses it and what happens, then asks. */
function RetireForm({ item, lastUsed, onDone }: { item: NHIInventoryItem; lastUsed: string; onDone: () => Promise<void> }) {
  const { t } = useTranslation();
  const submitKey = useRetryKey();
  const [reason, setReason] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const workload = item.source === "workload_api";
  const held = item.status === "held";
  const ref = item.ref ?? "";
  const plan = useApiQuery(["workload-revocation-preview", ref], () => api.previewWorkloadRevocation(ref), {
    enabled: workload && !held,
    retry: false,
  });
  const metadata = (item.metadata ?? {}) as { hosts?: string[] };
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      if (workload && held) await api.releaseWorkloadIdentity(ref, reason.trim(), submitKey.keyFor(["release", ref, reason]));
      else if (workload) await api.revokeWorkloadIdentity(ref, "cessationOfOperation", submitKey.keyFor(["revoke", ref]));
      else await api.revokeAPIToken(ref);
      await onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  };
  return (
    <div className="grid gap-3 text-sm">
      <p>{t("allIdentities.retire.lastUsed", { when: lastUsed })}</p>
      {metadata.hosts?.length ? <p>{t("allIdentities.retire.hosts", { hosts: metadata.hosts.join(", ") })}</p> : null}
      {!held && <p>{item.ends_by}</p>}
      {plan.data && (
        <ul className="grid list-disc gap-1 pl-5">
          {plan.data.consequences.map((sentence) => (
            <li key={sentence}>{sentence}</li>
          ))}
        </ul>
      )}
      {plan.error ? <p role="alert">{plan.error}</p> : null}
      <p>{t(workload ? (held ? "allIdentities.retire.release" : "allIdentities.retire.backWorkload") : "allIdentities.retire.backToken")}</p>
      {held && (
        <Field label={t("allIdentities.reason")} required>
          {(control) => <Input {...control} value={reason} onChange={(event) => setReason(event.target.value)} />}
        </Field>
      )}
      <label className="flex items-center gap-2">
        <Checkbox checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />
        {t("allIdentities.retire.confirm")}
      </label>
      {error && <p role="alert">{error}</p>}
      <Button type="button" disabled={busy || !confirmed || (held && !reason.trim()) || (workload && !held && !plan.data)} onClick={submit}>
        {t(held ? "allIdentities.action.release" : "allIdentities.action.retire")}
      </Button>
    </div>
  );
}
