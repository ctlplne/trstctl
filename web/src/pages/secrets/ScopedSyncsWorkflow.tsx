import { waitingRequestID } from "@/lib/approvalWaiting";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { ErrorState } from "@/components/StatePrimitives";
import { useCan } from "@/components/rbac";
import { formatDateTime } from "@/i18n/format";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type SecretScopedSync, type SecretScopedSyncPlan } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { removeSecretScopedSync } from "@/lib/scopedSyncsApi";

// A237: scoped secret sync. A definition keeps every secret under a source
// prefix in step with a KV v2 destination. The plan is value-free: each
// destination key with its action. Keys the sync didn't write are never
// touched unless the reviewed delete scope includes them. Auto definitions are
// applied by the control plane when their sources change; manual ones wait for
// a reviewed apply here; approval-gated ones (A237-L1) are planned like auto
// ones but applied only once members who write in the source approve each
// exact plan, and the panel names the request a plan waits for.

type DeleteScope = "none" | "managed" | "prefix";
type Mode = "manual" | "auto" | "approved";
type OutsideChange = "overwrite" | "hold";

// approvalRequestOf is the approval request an approval-gated plan waits for,
// as the apply's refusal or the reconciler's reason names it.
function approvalRequestOf(text: string): string | null {
  return /request(?:_id=| )([0-9a-f]{8}-[0-9a-f-]{27})/.exec(text)?.[1] ?? null;
}

export function ScopedSyncsWorkflow({ targets }: { targets: string[] }) {
  const { t } = useTranslation();
  const canWrite = useCan("secrets:write");
  const [syncs, setSyncs] = useState<SecretScopedSync[]>([]);
  const [selected, setSelected] = useState<SecretScopedSync | null>(null);
  const [plan, setPlan] = useState<SecretScopedSyncPlan | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // The sync whose removal waits for a yes.
  const [removing, setRemoving] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [source, setSource] = useState("");
  const [target, setTarget] = useState(targets[0] ?? "");
  const [destination, setDestination] = useState("");
  const [deleteScope, setDeleteScope] = useState<DeleteScope>("none");
  // A237-L2: take over keys the sync didn't write; a target that can't list
  // its keys takes a scoped sync only with this, from its delivery receipts.
  const [adoptExisting, setAdoptExisting] = useState(false);
  const [mode, setMode] = useState<Mode>("manual");
  const [nextMode, setNextMode] = useState<Mode>("manual");
  const [awaiting, setAwaiting] = useState<string | null>(null);
  // A237-L3: the replacement being edited for the selected definition.
  const [editing, setEditing] = useState<{
    name: string;
    source: string;
    target: string;
    destination: string;
    deleteScope: DeleteScope;
    interval: string;
    outsideChange: OutsideChange;
  } | null>(null);
  // A237-L7: a sync's own drift-check interval; "" is the 15-minute default.
  const [driftInterval, setDriftInterval] = useState("");
  const [outsideChange, setOutsideChange] = useState<OutsideChange>("overwrite");

  const refresh = useCallback(async () => {
    try {
      setSyncs((await api.listSecretScopedSyncs()).items);
      setError(null);
    } catch (cause) {
      setError(apiProblemMessage(cause, t("secrets.scopedSyncs.readFailed")));
    }
  }, [t]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (!target && targets[0]) setTarget(targets[0]);
  }, [target, targets]);

  async function open(id: string) {
    try {
      const opened = await api.getSecretScopedSync(id);
      setSelected(opened);
      setNextMode(opened.mode as Mode);
      setEditing(null);
      setPlan(null);
      setMessage(null);
      setAwaiting(null);
      setError(null);
    } catch (cause) {
      setError(apiProblemMessage(cause, t("secrets.scopedSyncs.readFailed")));
    }
  }

  async function define(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    try {
      const created = await api.defineSecretScopedSync({
        name: name.trim(),
        source_prefix: source.trim(),
        target,
        destination_prefix: destination.trim() || undefined,
        delete_scope: deleteScope,
        adopt_existing: adoptExisting || undefined,
        mode,
        reconcile_interval: driftInterval || undefined,
        outside_change: outsideChange === "hold" ? outsideChange : undefined,
      });
      setName("");
      setSource("");
      setDestination("");
      setAdoptExisting(false);
      setDriftInterval("");
      setOutsideChange("overwrite");
      setSelected(created);
      setNextMode(created.mode as Mode);
      setPlan(null);
      setError(null);
      await refresh();
    } catch (cause) {
      setError(apiProblemMessage(cause, t("secrets.scopedSyncs.defineFailed")));
    } finally {
      setBusy(false);
    }
  }

  async function preview() {
    if (!selected) return;
    setBusy(true);
    try {
      setPlan(await api.previewSecretScopedSync(selected.id));
      setMessage(null);
      setError(null);
    } catch (cause) {
      setError(apiProblemMessage(cause, t("secrets.scopedSyncs.previewFailed")));
    } finally {
      setBusy(false);
    }
  }

  async function apply() {
    if (!selected || !plan) return;
    setBusy(true);
    try {
      const receipt = await api.applySecretScopedSync(selected.id, { plan_digest: plan.plan_digest });
      setMessage(t("secrets.scopedSyncs.applied", { writes: String(receipt.writes.length), deletes: String(receipt.deletes.length) }));
      setPlan(null);
      setAwaiting(null);
      setError(null);
      setSelected(await api.getSecretScopedSync(selected.id));
    } catch (cause) {
      const reason = apiProblemMessage(cause, t("secrets.scopedSyncs.applyFailed"));
      const request = waitingRequestID(cause);
      if (request) {
        setError(null);
        setAwaiting(request);
        return;
      }
      await preview();
      setError(reason);
    } finally {
      setBusy(false);
    }
  }

  async function switchMode() {
    if (!selected) return;
    setBusy(true);
    try {
      const changed = await api.setSecretScopedSyncMode(selected.id, { mode: nextMode, edit_revision: selected.edit_revision });
      setSelected(changed);
      setNextMode(changed.mode as Mode);
      setError(null);
      await refresh();
    } catch (cause) {
      setError(apiProblemMessage(cause, t("secrets.scopedSyncs.modeFailed")));
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (!selected) return;
    setBusy(true);
    try {
      await removeSecretScopedSync(selected.id);
      setSelected(null);
      setRemoving(null);
      setMessage(t("secrets.scopedSyncs.removed"));
      setError(null);
      await refresh();
    } catch (cause) {
      setError(apiProblemMessage(cause, t("secrets.scopedSyncs.removeFailed")));
    } finally {
      setBusy(false);
    }
  }

  function startEdit() {
    if (!selected) return;
    setEditing({
      name: selected.name,
      source: selected.source_prefix,
      target: selected.target,
      destination: selected.destination_prefix ?? "",
      deleteScope: selected.delete_scope as DeleteScope,
      interval: selected.reconcile_interval ?? "",
      outsideChange: selected.outside_change as OutsideChange,
    });
  }

  async function replace(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selected || !editing) return;
    setBusy(true);
    try {
      const replaced = await api.replaceSecretScopedSync(selected.id, {
        name: editing.name.trim(),
        source_prefix: editing.source.trim(),
        target: editing.target,
        destination_prefix: editing.destination.trim() || undefined,
        key_transform: selected.key_transform as "path" | "env",
        delete_scope: editing.deleteScope,
        adopt_existing: selected.adopt_existing,
        // A237-L7: the chosen interval, or 0s back to the default.
        reconcile_interval: editing.interval || "0s",
        outside_change: editing.outsideChange,
        edit_revision: selected.edit_revision,
      });
      setSelected(replaced);
      setEditing(null);
      setPlan(null);
      setError(null);
      await refresh();
    } catch (cause) {
      setError(apiProblemMessage(cause, t("secrets.scopedSyncs.replaceFailed")));
    } finally {
      setBusy(false);
    }
  }

  const actionLabel: Record<string, string> = {
    create: t("secrets.scopedSyncs.action.create"),
    update: t("secrets.scopedSyncs.action.update"),
    unchanged: t("secrets.scopedSyncs.action.unchanged"),
    delete: t("secrets.scopedSyncs.action.delete"),
    deleting: t("secrets.scopedSyncs.action.deleting"),
    orphaned: t("secrets.scopedSyncs.action.orphaned"),
    unmanaged: t("secrets.scopedSyncs.action.unmanaged"),
    blocked: t("secrets.scopedSyncs.action.blocked"),
    held: t("secrets.scopedSyncs.action.held"),
  };
  const outsideOptions = (
    <>
      <option value="overwrite">{t("secrets.scopedSyncs.outside.overwrite")}</option>
      <option value="hold">{t("secrets.scopedSyncs.outside.hold")}</option>
    </>
  );
  const modeLabel = (value: string) =>
    value === "auto"
      ? t("secrets.scopedSyncs.mode.auto")
      : value === "approved"
        ? t("secrets.scopedSyncs.mode.approved")
        : t("secrets.scopedSyncs.mode.manual");
  const intervalLabels: Record<string, string> = {
    "": t("secrets.scopedSyncs.interval.default"),
    "5m0s": t("secrets.scopedSyncs.interval.5m"),
    "1h0m0s": t("secrets.scopedSyncs.interval.1h"),
    "6h0m0s": t("secrets.scopedSyncs.interval.6h"),
    "24h0m0s": t("secrets.scopedSyncs.interval.24h"),
  };
  const intervalOptions = Object.entries(intervalLabels).map(([value, label]) => (
    <option key={value || "default"} value={value}>
      {label}
    </option>
  ));
  const modeOptions = (
    <>
      <option value="manual">{t("secrets.scopedSyncs.mode.manual")}</option>
      <option value="auto">{t("secrets.scopedSyncs.mode.auto")}</option>
      <option value="approved">{t("secrets.scopedSyncs.mode.approved")}</option>
    </>
  );
  const waitingFor = awaiting ?? (selected?.reconcile_status === "awaiting_approval" ? approvalRequestOf(selected.reconcile_reason ?? "") : null);

  return (
    <section aria-labelledby="scoped-syncs-heading" className="grid gap-4 border-t border-border pt-4">
      <div>
        <h3 id="scoped-syncs-heading" className="font-semibold">
          {t("secrets.scopedSyncs.heading")}
        </h3>
        <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("secrets.scopedSyncs.description")}</p>
      </div>
      {error ? <ErrorState title={t("secrets.scopedSyncs.error")}>{error}</ErrorState> : null}
      {message ? <p role="status">{message}</p> : null}
      {syncs.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("secrets.scopedSyncs.empty")}</p>
      ) : (
        <ul className="grid gap-2" aria-label={t("secrets.scopedSyncs.listLabel")}>
          {syncs.map((sync) => (
            <li key={sync.id} className="flex flex-wrap items-center justify-between gap-2 rounded-control border border-border p-3 text-sm">
              <span>
                <strong>{sync.name}</strong>{" "}
                <span className="font-mono text-xs text-muted-foreground">
                  {t("secrets.scopedSyncs.route", { source: sync.source_prefix, target: sync.target, destination: sync.destination_prefix ?? "" })}
                </span>
              </span>
              <span className="rounded-control border border-border px-2 py-0.5 text-xs">{modeLabel(sync.mode)}</span>
              <Button type="button" variant="outline" onClick={() => void open(sync.id)}>
                {t("secrets.scopedSyncs.open")}
              </Button>
            </li>
          ))}
        </ul>
      )}

      {selected ? (
        <article aria-labelledby="scoped-sync-detail" className="ui-panel grid gap-3 p-comfortable text-sm">
          <h4 id="scoped-sync-detail" className="font-semibold">
            {selected.name}
          </h4>
          <p>{t("secrets.scopedSyncs.modeIs", { mode: modeLabel(selected.mode) })}</p>
          <p>{t("secrets.scopedSyncs.intervalIs", { interval: intervalLabels[selected.reconcile_interval ?? ""] ?? selected.reconcile_interval ?? "" })}</p>
          {selected.reconcile_status ? (
            <p
              className={
                selected.reconcile_status === "blocked" || selected.reconcile_status === "failed" ? "font-semibold text-risk-high" : "text-muted-foreground"
              }
            >
              {t("secrets.scopedSyncs.lastReconcile", {
                status: selected.reconcile_status,
                reason: selected.reconcile_reason ?? "",
                at: selected.last_reconcile_at ? formatDateTime(selected.last_reconcile_at) : "",
              })}
            </p>
          ) : null}
          {waitingFor ? (
            <p role="status" className="rounded-control border border-border p-3">
              {t("secrets.scopedSyncs.awaitingApproval", { request: waitingFor })}{" "}
              <Link to="/approvals" className="text-primary underline">
                {t("secrets.scopedSyncs.openApprovals")}
              </Link>
            </p>
          ) : null}
          {(selected.keys ?? []).length > 0 ? (
            <ul className="grid gap-1" aria-label={t("secrets.scopedSyncs.keysLabel")}>
              {(selected.keys ?? []).map((key) => (
                <li key={key.key} className="flex flex-wrap gap-2">
                  <span className="font-mono text-xs">{key.key}</span>
                  <span className="text-muted-foreground">{key.job_status ?? key.state}</span>
                  {key.refusal ? (
                    <span className="text-status-warning">
                      {key.refusal}
                      {key.next_attempt_at ? <span className="block">{t("secrets.sync.nextAttempt", { at: formatDateTime(key.next_attempt_at) })}</span> : null}
                    </span>
                  ) : null}
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-muted-foreground">{t("secrets.scopedSyncs.noKeys")}</p>
          )}
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" onClick={() => void preview()} disabled={busy}>
              {t("secrets.scopedSyncs.preview")}
            </Button>
            {canWrite ? (
              <>
                <Field label={t("secrets.scopedSyncs.changeMode")}>
                  {(control) => (
                    <Select {...control} value={nextMode} onChange={(event) => setNextMode(event.target.value as Mode)}>
                      {modeOptions}
                    </Select>
                  )}
                </Field>
                <Button type="button" variant="outline" onClick={() => void switchMode()} disabled={busy || nextMode === selected.mode}>
                  {t("secrets.scopedSyncs.setMode")}
                </Button>
                <Button type="button" variant="outline" onClick={startEdit} disabled={busy || editing !== null}>
                  {t("secrets.scopedSyncs.edit")}
                </Button>
                <Button type="button" variant="outline" onClick={() => setRemoving(selected.id)} disabled={busy || removing === selected.id}>
                  {t("secrets.scopedSyncs.remove")}
                </Button>
              </>
            ) : null}
          </div>
          {removing === selected.id ? (
            <div
              role="group"
              aria-label={t("secrets.scopedSyncs.remove")}
              className="grid justify-items-start gap-2 rounded-control border border-destructive/40 p-3"
            >
              <p>{t("secrets.scopedSyncs.removeConfirm", { name: selected.name })}</p>
              <div className="flex flex-wrap gap-2">
                <Button type="button" variant="destructive" onClick={() => void remove()} disabled={busy}>
                  {t("secrets.scopedSyncs.removeNow")}
                </Button>
                <Button type="button" variant="ghost" onClick={() => setRemoving(null)}>
                  {t("secrets.scopedSyncs.removeKeep")}
                </Button>
              </div>
            </div>
          ) : null}
          {editing ? (
            <form onSubmit={(event) => void replace(event)} className="grid max-w-xl gap-3" aria-label={t("secrets.scopedSyncs.editLabel")}>
              <p className="text-muted-foreground">{t("secrets.scopedSyncs.editHelp")}</p>
              <Field label={t("secrets.scopedSyncs.name")}>
                {(control) => (
                  <Input {...control} value={editing.name} maxLength={63} onChange={(event) => setEditing({ ...editing, name: event.target.value })} />
                )}
              </Field>
              <Field label={t("secrets.scopedSyncs.source")}>
                {(control) => <Input {...control} value={editing.source} onChange={(event) => setEditing({ ...editing, source: event.target.value })} />}
              </Field>
              <Field label={t("secrets.scopedSyncs.target")}>
                {(control) => (
                  <Select {...control} value={editing.target} onChange={(event) => setEditing({ ...editing, target: event.target.value })}>
                    {targets.map((id) => (
                      <option key={id} value={id}>
                        {id}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
              <Field label={t("secrets.scopedSyncs.destination")}>
                {(control) => (
                  <Input {...control} value={editing.destination} onChange={(event) => setEditing({ ...editing, destination: event.target.value })} />
                )}
              </Field>
              <Field label={t("secrets.scopedSyncs.deleteScope")}>
                {(control) => (
                  <Select
                    {...control}
                    value={editing.deleteScope}
                    onChange={(event) => setEditing({ ...editing, deleteScope: event.target.value as DeleteScope })}
                  >
                    <option value="none">{t("secrets.scopedSyncs.scope.none")}</option>
                    <option value="managed">{t("secrets.scopedSyncs.scope.managed")}</option>
                    <option value="prefix">{t("secrets.scopedSyncs.scope.prefix")}</option>
                  </Select>
                )}
              </Field>
              <Field label={t("secrets.scopedSyncs.interval")} description={t("secrets.scopedSyncs.intervalHelp")}>
                {(control) => (
                  <Select {...control} value={editing.interval} onChange={(event) => setEditing({ ...editing, interval: event.target.value })}>
                    {intervalOptions}
                  </Select>
                )}
              </Field>
              <Field label={t("secrets.scopedSyncs.outside")} description={t("secrets.scopedSyncs.outsideHelp")}>
                {(control) => (
                  <Select
                    {...control}
                    value={editing.outsideChange}
                    onChange={(event) => setEditing({ ...editing, outsideChange: event.target.value as OutsideChange })}
                  >
                    {outsideOptions}
                  </Select>
                )}
              </Field>
              <div className="flex flex-wrap gap-2">
                <Button type="submit" disabled={busy || !editing.name.trim() || !editing.source.trim() || !editing.target}>
                  {t("secrets.scopedSyncs.saveDefinition")}
                </Button>
                <Button type="button" variant="outline" onClick={() => setEditing(null)} disabled={busy}>
                  {t("secrets.scopedSyncs.cancelEdit")}
                </Button>
              </div>
            </form>
          ) : null}
          {plan ? (
            <div className="grid gap-2">
              <p>{t("secrets.scopedSyncs.summary", { changes: String(plan.changes), blocked: String(plan.blocked) })}</p>
              <ul className="grid gap-1" aria-label={t("secrets.scopedSyncs.planLabel")}>
                {plan.items.map((item) => (
                  <li key={item.key} className="flex flex-wrap gap-2">
                    <span className="font-mono text-xs">{item.key}</span>
                    <span className={item.action === "blocked" ? "font-semibold text-risk-high" : ""}>{actionLabel[item.action] ?? item.action}</span>
                    {item.reason ? <span className="text-muted-foreground">{item.reason}</span> : null}
                  </li>
                ))}
              </ul>
              {canWrite ? (
                <Button type="button" onClick={() => void apply()} disabled={busy || plan.blocked > 0 || plan.changes === 0}>
                  {t("secrets.scopedSyncs.apply")}
                </Button>
              ) : null}
            </div>
          ) : null}
        </article>
      ) : null}

      {canWrite ? (
        <form onSubmit={(event) => void define(event)} className="grid max-w-xl gap-3" aria-label={t("secrets.scopedSyncs.defineLabel")}>
          <Field label={t("secrets.scopedSyncs.name")}>
            {(control) => <Input {...control} value={name} maxLength={63} required onChange={(event) => setName(event.target.value)} />}
          </Field>
          <Field label={t("secrets.scopedSyncs.source")} description={t("secrets.scopedSyncs.sourceHelp")}>
            {(control) => <Input {...control} value={source} required onChange={(event) => setSource(event.target.value)} />}
          </Field>
          <Field label={t("secrets.scopedSyncs.target")}>
            {(control) => (
              <Select {...control} value={target} required onChange={(event) => setTarget(event.target.value)}>
                {targets.map((id) => (
                  <option key={id} value={id}>
                    {id}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          <Field label={t("secrets.scopedSyncs.destination")}>
            {(control) => <Input {...control} value={destination} onChange={(event) => setDestination(event.target.value)} />}
          </Field>
          <Field label={t("secrets.scopedSyncs.deleteScope")} description={t("secrets.scopedSyncs.deleteScopeHelp")}>
            {(control) => (
              <Select {...control} value={deleteScope} onChange={(event) => setDeleteScope(event.target.value as DeleteScope)}>
                <option value="none">{t("secrets.scopedSyncs.scope.none")}</option>
                <option value="managed">{t("secrets.scopedSyncs.scope.managed")}</option>
                <option value="prefix">{t("secrets.scopedSyncs.scope.prefix")}</option>
              </Select>
            )}
          </Field>
          <label className="flex items-start gap-2 text-sm">
            <Checkbox checked={adoptExisting} onChange={(event) => setAdoptExisting(event.target.checked)} />
            <span>
              {t("secrets.scopedSyncs.adoptExisting")}
              <span className="block text-muted-foreground">{t("secrets.scopedSyncs.adoptExistingHelp")}</span>
            </span>
          </label>
          <Field label={t("secrets.scopedSyncs.modeLabel")} description={t("secrets.scopedSyncs.modeHelp")}>
            {(control) => (
              <Select {...control} value={mode} onChange={(event) => setMode(event.target.value as Mode)}>
                {modeOptions}
              </Select>
            )}
          </Field>
          <Field label={t("secrets.scopedSyncs.interval")} description={t("secrets.scopedSyncs.intervalHelp")}>
            {(control) => (
              <Select {...control} value={driftInterval} onChange={(event) => setDriftInterval(event.target.value)}>
                {intervalOptions}
              </Select>
            )}
          </Field>
          <Field label={t("secrets.scopedSyncs.outside")} description={t("secrets.scopedSyncs.outsideHelp")}>
            {(control) => (
              <Select {...control} value={outsideChange} onChange={(event) => setOutsideChange(event.target.value as OutsideChange)}>
                {outsideOptions}
              </Select>
            )}
          </Field>
          <Button type="submit" disabled={busy || !name.trim() || !source.trim() || !target}>
            {t("secrets.scopedSyncs.define")}
          </Button>
        </form>
      ) : null}
    </section>
  );
}
