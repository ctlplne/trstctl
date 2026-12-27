import { type ReactNode, useMemo, useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/lib/access";
import { useOwnershipPage } from "@/components/ownership/useOwnershipPage";
import { ExpiryCoverage } from "@/components/ownership/ExpiryCoverage";
import { OwnerExpiryCheck } from "@/components/ownership/OwnerExpiryCheck";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useNavigate, useSearchParams } from "react-router-dom";
import { z } from "zod";
import { api, type Owner, type OwnershipAttribution, type OwnershipAttributionItem, type OwnershipException } from "@/lib/api";
import { OwnershipConflictsPanel } from "@/components/OwnershipConflictsPanel";
import { OwnershipCSVImport } from "@/components/OwnershipCSVImport";
import { OwnershipCockpit } from "@/components/ownership/OwnershipCockpit";
import { CMDBSyncPanel } from "@/components/CMDBSyncPanel";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { PageHeader } from "@/components/PageHeader";
import { DataGrid, type DataGridColumn } from "@/components/DataGrid";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { OwnerEditor } from "@/components/ownership/OwnerEditor";
import { acceptanceKey } from "@/components/ownership/OwnerResponsibility";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/components/ToastProvider";
import { OrphanGovernance } from "@/components/nhi";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { useTranslation, translateNow } from "@/i18n/I18nProvider";
import { who } from "@/lib/people";

type OwnerDisclosure = "directory" | "gaps" | "evidence";

function emptyOwnershipAttribution(): OwnershipAttribution {
  return { generated_at: new Date(0).toISOString(), items: [], summary: {}, coverage: [] };
}

function readOwnershipAttribution(): Promise<OwnershipAttribution> {
  const client = api as typeof api & { ownershipAttribution?: () => Promise<OwnershipAttribution> };
  return client.ownershipAttribution ? client.ownershipAttribution() : Promise.resolve(emptyOwnershipAttribution());
}

// UnownedQueuePanel surfaces the ownership gaps that block an incident (I1).
//
// Four counts, never one. A single "unowned: 47" would be a number nobody can
// act on: a missing owner record, an owner who names a person but no system, and
// an owner nobody has re-confirmed are three different pieces of work, and the
// middle one is the one people miss — it looks owned until somebody needs a
// blast radius.
function UnownedQueuePanel({ canWrite, directory, onReview }: { canWrite: boolean; directory: ReadonlyMap<string, Owner>; onReview: (id: string) => void }) {
  const { t, formatDate } = useTranslation();
  const queue = useOwnershipPage("unowned-identities", api.unownedIdentities);
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [exceptionTarget, setExceptionTarget] = useState<{ identity_id: string; name: string; allowGrant: boolean } | null>(null);
  const [identityLookup, setIdentityLookup] = useState("");
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [exceptionReason, setExceptionReason] = useState("");
  const [exceptionHours, setExceptionHours] = useState("24");
  const [exceptionBusy, setExceptionBusy] = useState(false);
  const [exceptionError, setExceptionError] = useState<string | null>(null);
  const [revokeTargetID, setRevokeTargetID] = useState<string | null>(null);
  const [revokeReason, setRevokeReason] = useState("");
  const exceptionHistory = useApiQuery(
    ["ownership-exceptions", exceptionTarget?.identity_id ?? "none"],
    () => api.ownershipExceptions(exceptionTarget!.identity_id),
    { enabled: exceptionTarget !== null },
  );
  const data = queue.data;
  // Guard the array, not just the object. A response whose shape is present but
  // whose items are absent is exactly what a fixture or a partial payload looks
  // like, and reading .slice on it takes down the whole Owners page rather than
  // hiding one panel.
  const items = data?.items ?? [];
  if (queue.error)
    return (
      <div role="alert" className="space-y-2">
        <p>{t("owners.readiness.pageUnavailable")}</p>
        <Button type="button" variant="outline" onClick={queue.refetch}>
          {t("owners.readiness.retryPage")}
        </Button>
        {queue.previous && (
          <Button type="button" variant="outline" onClick={queue.previous}>
            {t("owners.cockpit.queue.previous")}
          </Button>
        )}
      </div>
    );
  if (!data) return null;
  const activeExceptions = exceptionHistory.data?.filter((entry) => entry.active) ?? [];
  function inspectExceptionHistory() {
    const parsed = z.string().trim().uuid().safeParse(identityLookup);
    if (!parsed.success) {
      setLookupError(t("owners.readiness.lookupInvalid"));
      return;
    }
    setLookupError(null);
    setExceptionError(null);
    setExceptionTarget({ identity_id: parsed.data, name: parsed.data, allowGrant: false });
  }
  async function submitException() {
    if (!exceptionTarget) return;
    const reason = exceptionReason.trim();
    const hours = Number(exceptionHours);
    if (!reason || !Number.isFinite(hours) || hours <= 0 || hours > 720) {
      setExceptionError(t("owners.readiness.exceptionValidation"));
      return;
    }
    setExceptionBusy(true);
    setExceptionError(null);
    try {
      await api.grantOwnershipException(exceptionTarget.identity_id, {
        reason,
        expires_at: new Date(Date.now() + hours * 60 * 60 * 1000).toISOString(),
      });
      void queryClient.invalidateQueries({ queryKey: ["unowned-identities"] });
      void queryClient.invalidateQueries({ queryKey: ["ownership-exceptions", exceptionTarget.identity_id] });
      toast({ kind: "success", title: t("owners.readiness.exceptionGranted"), description: exceptionTarget.name });
      setExceptionTarget(null);
      setExceptionReason("");
    } catch (err) {
      setExceptionError(err instanceof Error ? err.message : String(err));
    } finally {
      setExceptionBusy(false);
    }
  }

  async function submitRevocation(exceptionID: string) {
    if (!exceptionTarget) return;
    const reason = revokeReason.trim();
    if (!reason) {
      setExceptionError(t("owners.readiness.revocationReasonRequired"));
      return;
    }
    setExceptionBusy(true);
    setExceptionError(null);
    try {
      const revoked = await api.revokeOwnershipException(exceptionTarget.identity_id, exceptionID, { reason });
      queryClient.setQueryData<OwnershipException[]>(["ownership-exceptions", exceptionTarget.identity_id], (prior) =>
        prior?.map((entry) => (entry.id === revoked.id ? revoked : entry)),
      );
      void queryClient.invalidateQueries({ queryKey: ["ownership-exceptions", exceptionTarget.identity_id] });
      void queryClient.invalidateQueries({ queryKey: ["unowned-identities"] });
      toast({ kind: "success", title: t("owners.readiness.exceptionRevoked"), description: exceptionTarget.name });
      setRevokeTargetID(null);
      setRevokeReason("");
    } catch (err) {
      setExceptionError(err instanceof Error ? err.message : String(err));
    } finally {
      setExceptionBusy(false);
    }
  }

  return (
    <>
      <section aria-labelledby="unowned-heading" className="ui-panel space-y-3 p-comfortable">
        <h2 id="unowned-heading" className="text-title font-semibold">
          {translateNow("source.unowned.queue.i1own00001")}
        </h2>
        <p className="text-sm">
          {translateNow("source.unowned.counts.i1own00002", {
            value1: String(data.counts?.no_owner ?? 0),
            value2: String(data.counts?.owner_missing_application_model ?? 0),
            value3: String(data.counts?.ownership_never_attested ?? 0),
          })}{" "}
          {t("owners.readiness.staleCount", { count: String(data.counts?.ownership_attestation_stale ?? 0) })}
        </p>
        <form
          className="grid gap-2 rounded-panel border border-border p-3 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-end"
          onSubmit={(event) => {
            event.preventDefault();
            inspectExceptionHistory();
          }}
        >
          <div className="grid gap-1">
            <label className="text-body font-medium" htmlFor="ownership-exception-identity-lookup">
              {t("owners.readiness.lookupIdentity")}
            </label>
            <Input
              id="ownership-exception-identity-lookup"
              value={identityLookup}
              onChange={(event) => setIdentityLookup(event.target.value)}
              autoComplete="off"
            />
            <p className="text-caption text-muted-foreground">{t("owners.readiness.lookupHelp")}</p>
            {lookupError && (
              <p role="alert" className="text-caption text-risk-critical">
                {lookupError}
              </p>
            )}
          </div>
          <Button type="submit" variant="outline">
            {t("owners.readiness.lookupHistory")}
          </Button>
        </form>
        {items.length === 0 && <p className="text-sm text-muted-foreground">{t(queue.previous ? "owners.readiness.emptyPage" : "owners.readiness.noGaps")}</p>}
        <ul className="space-y-2 text-sm">
          {items.map((item) => {
            const owner = item.reason !== "no_owner" && item.owner_id ? directory.get(item.owner_id) : undefined;
            return (
              <li key={item.identity_id} className="border-b border-border pb-2 last:border-0">
                <span className="break-all font-mono text-xs">{item.name}</span>
                <span className="mt-1 block text-caption text-muted-foreground">{item.detail}</span>
                <div className="mt-2 flex flex-wrap gap-2">
                  {owner && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className="h-auto max-w-full whitespace-normal break-all"
                      aria-label={t("owners.readiness.reviewFor", { owner: owner.name, identity: item.name })}
                      onClick={() => onReview(owner.id)}
                    >
                      {t("owners.readiness.reviewOwner", { owner: owner.name })}
                    </Button>
                  )}
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    aria-label={canWrite ? undefined : t("owners.viewerHistory", { name: item.name })}
                    onClick={() => {
                      setExceptionTarget({ identity_id: item.identity_id, name: item.name, allowGrant: canWrite });
                      setExceptionError(null);
                    }}
                  >
                    {t(canWrite ? "owners.readiness.grantTemporary" : "owners.readiness.lookupHistory")}
                  </Button>
                </div>
              </li>
            );
          })}
        </ul>
        {(queue.previous || queue.next) && (
          <div className="flex flex-wrap gap-2 items-center">
            <span role="status" className="text-caption text-muted-foreground">
              {t("owners.readiness.pageScope", { number: String(queue.number) })}
            </span>
            <Button type="button" size="sm" variant="outline" disabled={queue.fetching || !queue.previous} onClick={queue.previous}>
              {t("owners.cockpit.queue.previous")}
            </Button>
            <Button type="button" size="sm" variant="outline" disabled={queue.fetching || !queue.next} onClick={queue.next}>
              {t("owners.cockpit.queue.next")}
            </Button>
          </div>
        )}
        {items.length > 0 && <p className="text-caption text-muted-foreground">{data.guidance}</p>}
      </section>
      <Dialog
        open={exceptionTarget !== null}
        onClose={() => {
          if (!exceptionBusy) setExceptionTarget(null);
        }}
        titleId="ownership-exception-title"
        // The shared panel animation owns `transform`, which would erase this
        // tall form's translate-based centering and push its footer off-screen.
        panelAnimation="none"
        panelClassName="fixed left-1/2 top-1/2 grid max-h-[calc(100dvh-2rem)] w-[min(92vw,30rem)] -translate-x-1/2 -translate-y-1/2 gap-4 overflow-y-auto overscroll-contain rounded-panel border border-border bg-card p-5 shadow-elevation3"
      >
        {exceptionTarget && (
          <div className="grid gap-4">
            <h2 id="ownership-exception-title" className="text-title font-semibold">
              {t("owners.readiness.exceptionTitle", { name: exceptionTarget.name })}
            </h2>
            <p className="text-sm text-muted-foreground">{t("owners.readiness.exceptionDescription")}</p>
            {exceptionHistory.loading && <p role="status">{t("owners.readiness.exceptionsLoading")}</p>}
            {exceptionHistory.error && <p role="alert">{exceptionHistory.error}</p>}
            {exceptionHistory.data?.map((entry) => (
              <section
                key={entry.id}
                className="grid gap-2 rounded-panel border border-border p-3"
                aria-label={t("owners.readiness.exceptionRecord", { id: entry.id })}
              >
                <p className="font-medium">{entry.active ? t("owners.readiness.exceptionActive") : t("owners.readiness.exceptionInactive")}</p>
                <p>{entry.reason}</p>
                <p className="text-caption text-muted-foreground">
                  {t("owners.readiness.exceptionEvidence", {
                    actor: who(entry.granted_by, entry.granted_by_person),
                    date: formatDate(entry.expires_at),
                  })}
                </p>
                {entry.revoked_at && (
                  <p className="text-caption text-muted-foreground">
                    {t("owners.readiness.revocationEvidence", {
                      actor: who(entry.revoked_by, entry.revoked_by_person) ?? t("owners.readiness.unknownActor"),
                      date: formatDate(entry.revoked_at),
                      reason: entry.revocation_reason ?? "",
                    })}
                  </p>
                )}
                <p className="font-mono text-xs">{entry.id}</p>
                {canWrite && entry.active && revokeTargetID !== entry.id && (
                  <Button
                    type="button"
                    variant="outline"
                    disabled={exceptionBusy}
                    onClick={() => {
                      setRevokeTargetID(entry.id);
                      setRevokeReason("");
                      setExceptionError(null);
                    }}
                  >
                    {t("owners.readiness.revokeException")}
                  </Button>
                )}
                {canWrite && entry.active && revokeTargetID === entry.id && (
                  <form
                    className="grid gap-2"
                    onSubmit={(event) => {
                      event.preventDefault();
                      void submitRevocation(entry.id);
                    }}
                  >
                    <label className="grid gap-1 text-body font-medium" htmlFor="ownership-exception-revoke-reason">
                      {t("owners.readiness.revocationReason")}
                      <Textarea
                        id="ownership-exception-revoke-reason"
                        value={revokeReason}
                        onChange={(event) => setRevokeReason(event.target.value)}
                        required
                      />
                    </label>
                    <div className="flex justify-end gap-2">
                      <Button type="button" variant="ghost" disabled={exceptionBusy} onClick={() => setRevokeTargetID(null)}>
                        {translateNow("source.cancel.19766ed6cc")}
                      </Button>
                      <Button type="submit" disabled={exceptionBusy}>
                        {t("owners.readiness.confirmRevocation")}
                      </Button>
                    </div>
                  </form>
                )}
              </section>
            ))}
            {exceptionHistory.data?.length === 0 && !exceptionTarget.allowGrant && (
              <p className="text-sm text-muted-foreground">{t("owners.readiness.noHistory")}</p>
            )}
            {canWrite && exceptionTarget.allowGrant && exceptionHistory.data && activeExceptions.length === 0 && (
              <form
                className="grid gap-4"
                onSubmit={(event) => {
                  event.preventDefault();
                  void submitException();
                }}
              >
                <label className="grid gap-1 text-body font-medium" htmlFor="ownership-exception-reason">
                  {t("owners.readiness.reason")}
                  <Textarea
                    id="ownership-exception-reason"
                    className="min-h-24 font-normal"
                    value={exceptionReason}
                    onChange={(event) => setExceptionReason(event.target.value)}
                    required
                  />
                </label>
                <label className="grid gap-1 text-body font-medium" htmlFor="ownership-exception-hours">
                  {t("owners.readiness.expiryHours")}
                  <Input
                    id="ownership-exception-hours"
                    type="number"
                    min="1"
                    max="720"
                    className="font-normal"
                    value={exceptionHours}
                    onChange={(event) => setExceptionHours(event.target.value)}
                    required
                  />
                </label>
                <div className="flex justify-end gap-2">
                  <Button type="submit" disabled={exceptionBusy}>
                    {t("owners.readiness.grant")}
                  </Button>
                </div>
              </form>
            )}
            {exceptionError && <p className="text-sm font-medium text-risk-critical">{exceptionError}</p>}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" disabled={exceptionBusy} onClick={() => setExceptionTarget(null)}>
                {translateNow("source.cancel.19766ed6cc")}
              </Button>
            </div>
          </div>
        )}
      </Dialog>
    </>
  );
}

export function Owners() {
  const { user } = useAuth();
  const canWrite = hasPermission(user, "owners:write");
  const [params] = useSearchParams();
  // Drop pending forms and selections when the operator, access or linked owner changes.
  return <OwnerWorkspace key={JSON.stringify([user?.tenant_id, user?.subject, canWrite, params.get("owner")])} canWrite={canWrite} />;
}

function OwnerWorkspace({ canWrite }: { canWrite: boolean }) {
  const { user } = useAuth();
  const { t, formatDate } = useTranslation();
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const ownerID = searchParams.get("owner");
  // A page that needs an owner sends the person here with the page to come back to.
  const returnTo = searchParams.get("return");
  const [query, setQuery] = useState(() => ownerID ?? searchParams.get("q") ?? "");
  const [kind, setKind] = useState(() => searchParams.get("kind") ?? "all");
  const [notAccepted, setNotAccepted] = useState(() => searchParams.get("acceptance") === "not_accepted");
  // S-C5a pilot: the query layer replaces useResource — the cache is the one
  // source of row truth, mutations write through setQueryData for instant UI
  // and invalidate for server truth (the refetch useResource never had).
  const queryClient = useQueryClient();
  const { data, loading, error } = useApiQuery(["owners"], api.owners);
  const attribution = useApiQuery(["ownership-attribution"], readOwnershipAttribution);
  const readiness = useApiQuery(["unowned-identities"], () => api.unownedIdentities());
  const { toast } = useToast();
  const rows = data;
  const addKind = searchParams.get("add");
  const [editor, setEditor] = useState<{ owner?: Owner; kind: Owner["kind"] } | null>(
    canWrite && (addKind === "user" || addKind === "team") ? { kind: addKind } : null,
  );
  const [attestingID, setAttestingID] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Owner | null>(null);
  const [deleteConfirm, setDeleteConfirm] = useState("");
  const [deleteBusy, setDeleteBusy] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [open, setOpen] = useState<Record<OwnerDisclosure, boolean>>({
    directory: !!ownerID,
    gaps: false,
    evidence: searchParams.get("status") === "orphaned",
  });
  const owners = useMemo(() => rows ?? [], [rows]);
  const tenantID = user?.tenant_id;
  const directory = useMemo(
    () => new Map(owners.filter((owner) => tenantID && owner.tenant_id === tenantID).map((owner) => [owner.id, owner] as const)),
    [owners, tenantID],
  );
  // A link from a count of records without an owner opens exactly those records.
  const orphanedOnly = searchParams.get("status") === "orphaned";
  const attributionRows = useMemo(() => (attribution.data?.items ?? []).filter((item) => !orphanedOnly || !item.owner), [attribution.data, orphanedOnly]);
  const attributionColumns = useMemo<DataGridColumn<OwnershipAttributionItem>[]>(
    () => [
      { id: "display_name", header: t("owners.attribution.nhi"), cell: (item) => item.display_name },
      { id: "kind", header: t("owners.attribution.kind"), cell: (item) => item.kind },
      { id: "owner", header: t("owners.attribution.owner"), cell: (item) => item.owner?.name ?? t("owners.attribution.unattributed") },
      { id: "owner_kind", header: t("owners.attribution.ownerKind"), cell: (item) => item.owner?.kind ?? t("owners.attribution.orphaned") },
      { id: "source", header: t("owners.attribution.source"), cell: (item) => item.attribution_source },
    ],
    [t],
  );
  const kinds = useMemo(() => Array.from(new Set(owners.map((owner) => owner.kind).filter(Boolean))).sort(), [owners]);
  const selectedOwner = ownerID ? directory.get(ownerID) : undefined;
  // A stale link must never become a name or email search. Only an explicit
  // change to the search box should broaden the result beyond this owner.
  const linked = !!ownerID && query === ownerID;
  const filteredOwners = useMemo(() => {
    if (!linked) return filterOwners(owners, query, kind).filter((owner) => !notAccepted || (owner.acceptance && owner.acceptance !== "accepted"));
    return selectedOwner && (kind === "all" || selectedOwner.kind === kind) ? [selectedOwner] : [];
  }, [kind, notAccepted, owners, query, linked, selectedOwner]);
  function openEdit(owner: Owner) {
    setEditor({ owner, kind: owner.kind });
  }

  function openCreate(kind: Owner["kind"] = "team") {
    setEditor({ kind });
  }

  function focusOwnerDirectory(id: string) {
    setEditor(null);
    if (returnTo?.startsWith("/") && !returnTo.startsWith("//")) {
      navigate(returnTo);
      return;
    }
    setQuery(id);
    setKind("all");
    setOpen((current) => ({ ...current, directory: true }));
    window.requestAnimationFrame(() => document.getElementById("owner-search")?.focus());
  }

  function openDelete(owner: Owner) {
    setDeleteTarget(owner);
    setDeleteConfirm("");
    setDeleteError(null);
  }

  async function attestOwner(owner: Owner) {
    setAttestingID(owner.id);
    try {
      if (!user) return;
      const updated = await api.attestOwner(owner.id, newIdempotencyKey(), { tenant_id: user.tenant_id, subject: user.subject });
      if (updated.id !== owner.id || updated.tenant_id !== user.tenant_id || !updated.ownership_attested || !updated.ownership_current)
        throw new Error(t("owners.readiness.attestFailed"));
      queryClient.setQueryData<Owner[]>(["owners"], (current) => current?.map((item) => (item.id === updated.id ? updated : item)));
      void queryClient.invalidateQueries({ queryKey: ["unowned-identities"] });
      toast({ kind: "success", title: t("owners.readiness.attested"), description: updated.name });
    } catch (err) {
      toast({ kind: "error", title: t("owners.readiness.attestFailed"), description: err instanceof Error ? err.message : String(err) });
    } finally {
      setAttestingID(null);
    }
  }

  async function submitDelete() {
    if (!deleteTarget || deleteConfirm !== deleteTarget.name) return;
    const target = deleteTarget;
    setDeleteBusy(true);
    setDeleteError(null);
    try {
      await api.deleteOwner(target.id);
      queryClient.setQueryData<Owner[]>(["owners"], (current) => (current ? current.filter((owner) => owner.id !== target.id) : current));
      void queryClient.invalidateQueries({ queryKey: ["owners"] });
      setDeleteTarget(null);
      setDeleteConfirm("");
      toast({ kind: "success", title: t("parity.ownerDeleted_079d61"), description: target.name });
    } catch (err) {
      setDeleteError(err instanceof Error ? err.message : String(err));
    } finally {
      setDeleteBusy(false);
    }
  }

  const columns: DataGridColumn<Owner>[] = [
    { id: "name", header: "Name", cell: (owner) => owner.name },
    { id: "kind", header: "Kind", cell: (owner) => owner.kind },
    { id: "application", header: t("owners.readiness.applicationID"), cell: (owner) => owner.application_id ?? "Unknown" },
    { id: "environment", header: t("owners.readiness.environment"), cell: (owner) => owner.environment ?? "Unknown" },
    {
      id: "readiness",
      header: t("owners.readiness.column"),
      cell: (owner) => (
        <span className={owner.ownership_current ? "text-status-success" : "text-risk-critical"}>
          {owner.ownership_current
            ? owner.ownership_attestation_due_at
              ? t("owners.readiness.current", { date: formatDate(owner.ownership_attestation_due_at) })
              : t("owners.readiness.currentNoDate")
            : owner.ownership_complete
              ? owner.ownership_attested
                ? t("owners.readiness.due")
                : t("owners.readiness.needsAttestation")
              : t("owners.readiness.incomplete")}
        </span>
      ),
    },
    {
      id: "acceptance",
      header: t("owners.role.heading"),
      cell: (owner) => (
        <span className={owner.acceptance === "accepted" ? "text-status-success" : owner.acceptance ? "text-risk-critical" : "text-muted-foreground"}>
          {owner.acceptance ? t(acceptanceKey(owner.acceptance)) : t("owners.role.acceptance.nobody")}
        </span>
      ),
    },
    {
      // I2: where this ownership claim came from, and when that source last
      // said it. An owner with no recorded origin reads as "not recorded" and
      // never as "manual" — absence of provenance is not evidence of a human.
      id: "ownership_source",
      header: translateNow("source.ownership.source.column.i2own00006"),
      cell: (owner) =>
        owner.ownership_source ? (
          <span className="text-caption">
            {owner.ownership_source_observed_at
              ? translateNow("source.ownership.source.observed.i2own00008", {
                  value1: owner.ownership_source,
                  value2: formatDate(owner.ownership_source_observed_at),
                })
              : owner.ownership_source}
          </span>
        ) : (
          <span className="text-caption text-muted-foreground">{translateNow("source.ownership.source.unrecorded.i2own00007")}</span>
        ),
    },
    {
      id: "actions",
      header: "Actions",
      cell: (owner) => (
        <div className="flex flex-wrap gap-2">
          <Button type="button" size="sm" variant="outline" onClick={() => openEdit(owner)}>
            {t("parity.edit_530164")}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={!owner.ownership_complete || attestingID === owner.id}
            onClick={() => void attestOwner(owner)}
          >
            {owner.ownership_attested ? t("owners.readiness.reattest") : t("owners.readiness.attest")}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="border-risk-critical/40 text-risk-critical hover:bg-risk-critical/10"
            onClick={() => openDelete(owner)}
          >
            {t("parity.delete_f6fdbe")}
          </Button>
        </div>
      ),
    },
  ];

  const coverage =
    loading || attribution.loading ? (
      <LoadingState>{t("owners.design.checkingCoverage")}</LoadingState>
    ) : error || attribution.error ? (
      <ErrorState title={t("owners.design.coverageError")}>{error || attribution.error}</ErrorState>
    ) : (
      <OwnershipCockpit
        key={searchParams.get("certificate") ?? ""}
        requestedCertificate={searchParams.get("certificate") ?? undefined}
        owners={owners}
        attribution={attribution.data ?? emptyOwnershipAttribution()}
        readiness={readiness.data ?? undefined}
        canWrite={canWrite}
        onCreateOwner={openCreate}
        onEditOwner={openEdit}
        onAttestOwner={(owner) => void attestOwner(owner)}
        attestingID={attestingID}
      />
    );

  return (
    <section aria-labelledby="owners-heading" className="space-y-4">
      <PageHeader
        titleId="owners-heading"
        title={t("nav.item.ownership")}
        description={t("owners.design.answer")}
        technicalDetails={t("owners.design.technicalDetails")}
        actions={
          canWrite && (
            <Button type="button" onClick={() => openCreate()}>
              {t("owners.readiness.add")}
            </Button>
          )
        }
      />

      {!canWrite && <p className="text-sm text-muted-foreground">{t("owners.viewerHelp")}</p>}
      {selectedOwner && !loading && !error && (
        <section aria-label={t("owners.expiry.focus", { name: selectedOwner.name })} className="grid gap-3 rounded-panel border border-border p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="font-semibold">{t("owners.expiry.focus", { name: selectedOwner.name })}</h2>
              <p className="break-all text-sm">{selectedOwner.email || t("owners.expiry.missing")}</p>
            </div>
            {canWrite && (
              <Button type="button" variant="outline" size="sm" onClick={() => openEdit(selectedOwner)}>
                {t("owners.expiry.edit")}
              </Button>
            )}
          </div>
          <OwnerExpiryCheck owner={selectedOwner} />
        </section>
      )}
      {!ownerID && coverage}
      {user && hasPermission(user, "owners:read") && hasPermission(user, "notifications:read") && !loading && !error && (
        <ExpiryCoverage
          key={JSON.stringify([user.tenant_id, user.subject, canWrite, hasPermission(user, "notifications:write")])}
          user={user}
          directory={directory}
          canEdit={canWrite}
        />
      )}

      <OwnerDetails
        title={t("owners.design.disclosure.directory")}
        open={open.directory}
        onToggle={(value) => setOpen((current) => ({ ...current, directory: value }))}
      >
        <div className="grid gap-4">
          <p className="max-w-3xl text-sm text-muted-foreground">{t(canWrite ? "owners.design.directoryHelp" : "owners.viewerDirectory")}</p>
          {loading && <LoadingState>{translateNow("source.loading.owners.8fcc1cacd9")}</LoadingState>}
          {error && <ErrorState title={translateNow("source.could.not.load.owners.f32406fb21")}>{error}</ErrorState>}
          {rows && (
            <>
              <form className="flex flex-wrap items-end gap-3" role="search" onSubmit={(event) => event.preventDefault()}>
                <label className="grid gap-1 text-body font-medium" htmlFor="owner-search">
                  {translateNow("source.search.owners.55a040f1a5")}
                  <input
                    id="owner-search"
                    type="search"
                    value={query}
                    onChange={(event) => setQuery(event.target.value)}
                    className="min-h-9 w-72 max-w-full rounded-control border border-border bg-background px-3 py-2 text-body font-normal"
                    placeholder={translateNow("source.owner.name.id.email.or.kind.d0081dd7f1")}
                  />
                </label>
                <label className="grid gap-1 text-body font-medium" htmlFor="owner-kind">
                  {translateNow("source.owner.kind.eb9923cec7")}
                  <select
                    id="owner-kind"
                    value={kind}
                    onChange={(event) => setKind(event.target.value)}
                    className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body font-normal"
                  >
                    <option value="all">{translateNow("source.all.kinds.ddd0c2108e")}</option>
                    {kinds.map((ownerKind) => (
                      <option key={ownerKind} value={ownerKind}>
                        {ownerKind}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="flex items-center gap-2 pb-2 text-body font-medium" htmlFor="owner-not-accepted">
                  <Checkbox id="owner-not-accepted" checked={notAccepted} onChange={(event) => setNotAccepted(event.target.checked)} />
                  {t("owners.role.filter.notAccepted")}
                </label>
                <p className="pb-2 text-caption text-muted-foreground">
                  {translateNow("source.showing.d604310a78")} {filteredOwners.length} {translateNow("source.of.28391d3bc6")} {rows.length}
                </p>
              </form>

              <DataGrid
                ariaLabel="Credential owners"
                rows={filteredOwners}
                columns={canWrite ? columns : columns.filter((column) => column.id !== "actions")}
                getRowId={(owner) => owner.id}
                state={filteredOwners.length === 0 ? "empty" : "ready"}
                stateTitle={
                  linked && !selectedOwner
                    ? t("owners.design.unavailableOwner")
                    : rows.length === 0
                      ? t("owners.design.noOwners")
                      : t("owners.design.noOwnerMatches")
                }
                stateMessage={
                  linked && !selectedOwner
                    ? t("owners.design.unavailableOwnerHelp")
                    : rows.length === 0
                      ? t(canWrite ? "owners.design.noOwnersHelp" : "owners.viewerEmpty")
                      : t("owners.design.noOwnerMatchesHelp")
                }
              />
            </>
          )}
        </div>
      </OwnerDetails>

      {ownerID && coverage}

      <OwnerDetails title={t("owners.design.disclosure.gaps")} open={open.gaps} onToggle={(value) => setOpen((current) => ({ ...current, gaps: value }))}>
        <div className="grid gap-4">
          <p className="max-w-3xl text-sm text-muted-foreground">{t(canWrite ? "owners.design.gapsHelp" : "owners.viewerGaps")}</p>
          <OrphanGovernance owners={owners} />
          <UnownedQueuePanel canWrite={canWrite} directory={directory} onReview={focusOwnerDirectory} />
        </div>
      </OwnerDetails>

      <OwnerDetails
        title={t("owners.design.disclosure.evidence")}
        open={open.evidence}
        onToggle={(value) => setOpen((current) => ({ ...current, evidence: value }))}
      >
        <div className="grid gap-4">
          <p className="max-w-3xl text-sm text-muted-foreground">{t("owners.design.evidenceRule")}</p>
          <CMDBSyncPanel />
          <OwnershipCSVImport />
          <OwnershipConflictsPanel canWrite={canWrite} />
          {attribution.loading && <LoadingState>{t("owners.attribution.loading")}</LoadingState>}
          {attribution.error && <ErrorState title={t("owners.attribution.error")}>{attribution.error}</ErrorState>}
          {attribution.data && (
            <section aria-labelledby="owner-attribution-heading" className="space-y-3">
              <h2 id="owner-attribution-heading" className="text-title font-semibold">
                {t("owners.attribution.heading")}
              </h2>
              {orphanedOnly && (
                <p role="status" className="text-sm text-muted-foreground">
                  {t("owners.attribution.orphanedOnly", { count: attributionRows.length })}
                </p>
              )}
              <DataGrid
                ariaLabel={t("owners.attribution.ariaLabel")}
                rows={attributionRows}
                columns={attributionColumns}
                getRowId={(item) => item.id}
                state={attributionRows.length === 0 ? "empty" : "ready"}
                stateTitle={t("owners.attribution.emptyTitle")}
                stateMessage={t("owners.attribution.emptyMessage")}
              />
            </section>
          )}
        </div>
      </OwnerDetails>

      {canWrite && editor && (
        <OwnerEditor key={`${editor.owner?.id ?? "new"}:${editor.kind}`} {...editor} close={() => setEditor(null)} review={focusOwnerDirectory} />
      )}

      <Dialog
        open={canWrite && deleteTarget !== null}
        onClose={() => {
          if (!deleteBusy) setDeleteTarget(null);
        }}
        titleId="owner-delete-title"
        descriptionId="owner-delete-description"
        role="alertdialog"
        closeOnBackdropClick={false}
        panelClassName="fixed left-1/2 top-1/2 grid w-[min(92vw,30rem)] -translate-x-1/2 -translate-y-1/2 gap-4 rounded-panel border border-border bg-card p-5 shadow-elevation3"
      >
        {deleteTarget && (
          <form
            className="grid gap-4"
            onSubmit={(event) => {
              event.preventDefault();
              void submitDelete();
            }}
          >
            <div>
              <h2 id="owner-delete-title" className="text-title font-semibold">
                {translateNow("source.delete.e2d0a54968")} {deleteTarget.name}
              </h2>
              <p id="owner-delete-description" className="mt-1 text-sm text-muted-foreground">
                {t("parity.deletingAnOwnerRemovesTheAccountability_cdfad5")}
              </p>
            </div>
            <label className="grid gap-1 text-body font-medium" htmlFor="owner-delete-confirm">
              {t("parity.typeTheExactOwnerName_1205b0")}
              <input
                id="owner-delete-confirm"
                className="min-h-9 rounded-control border border-border bg-background px-3 py-2 text-body font-normal"
                value={deleteConfirm}
                onChange={(event) => setDeleteConfirm(event.target.value)}
                placeholder={deleteTarget.name}
                autoComplete="off"
                spellCheck={false}
                required
              />
            </label>
            {deleteError && <p className="text-sm font-medium text-risk-critical">{deleteError}</p>}
            <div className="flex flex-wrap justify-end gap-2">
              <Button type="button" variant="ghost" onClick={() => setDeleteTarget(null)} disabled={deleteBusy}>
                {translateNow("source.cancel.19766ed6cc")}
              </Button>
              <Button
                type="submit"
                variant="outline"
                className="border-risk-critical/40 text-risk-critical hover:bg-risk-critical/10"
                disabled={deleteBusy || deleteConfirm !== deleteTarget.name}
              >
                {t("parity.deleteOwner_b5f9bd")}
              </Button>
            </div>
          </form>
        )}
      </Dialog>
    </section>
  );
}

function OwnerDetails({ title, open, onToggle, children }: { title: string; open: boolean; onToggle: (open: boolean) => void; children: ReactNode }) {
  return (
    <details className="rounded-panel border border-border bg-card shadow-elevation1" open={open} onToggle={(event) => onToggle(event.currentTarget.open)}>
      <summary className="cursor-pointer px-4 py-3 font-semibold text-foreground">{title}</summary>
      <div className="border-t border-border p-4">{open ? children : null}</div>
    </details>
  );
}

function filterOwners(owners: Owner[], query: string, kind: string): Owner[] {
  const needle = query.trim().toLowerCase();
  // A direct review must not include another record that happens to quote
  // this ID in a name or email address.
  const exact = needle && owners.find((owner) => owner.id.toLowerCase() === needle && (kind === "all" || owner.kind === kind));
  if (exact) return [exact];
  return owners.filter((owner) => {
    const matchesKind = kind === "all" || owner.kind === kind;
    if (!matchesKind) return false;
    if (!needle) return true;
    return [owner.id, owner.name, owner.kind, owner.email ?? ""].join(" ").toLowerCase().includes(needle);
  });
}
