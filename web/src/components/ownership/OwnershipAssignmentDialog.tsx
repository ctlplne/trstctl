import { useEffect, useRef, useState } from "react";
import { hasPermission } from "@/lib/access";
import { useAuth } from "@/auth/AuthProvider";
import { Link } from "react-router-dom";
import { api, type Identity, type Owner } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useQueryClient } from "@/lib/query";
import { useToast } from "@/components/ToastProvider";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { OwnerExpiryCheck } from "@/components/ownership/OwnerExpiryCheck";

type Props = {
  inventoryIDs: string[];
  owners: Owner[];
  peopleOnly?: boolean;
  includesCertificate?: boolean;
  defaultOwnerID?: string;
  /** Names of the owners that the selected records have now, one per distinct owner; empty when none has one. */
  currentOwners?: string[];
  onClose: () => void;
  onAssigned: (ownerID: string) => void;
  onCreateOwner?: () => void;
};

export function OwnershipAssignmentDialog(props: Props) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const { user } = useAuth();
  const [reviewer] = useState(() => user && { tenant_id: user.tenant_id, subject: user.subject });
  const canSubmit = !!reviewer && reviewer.tenant_id === user?.tenant_id && reviewer.subject === user?.subject && hasPermission(user, "owners:write");
  const { onClose } = props;
  useEffect(() => {
    if (!canSubmit) onClose();
  }, [canSubmit, onClose]);
  const attempt = useRef<{ body: string; key: string } | null>(null);
  const [assignmentOwnerID, setAssignmentOwnerID] = useState(props.defaultOwnerID ?? "");
  const [assignmentReason, setAssignmentReason] = useState("");
  const [assignmentBusy, setAssignmentBusy] = useState(false);
  const [assignmentError, setAssignmentError] = useState<string | null>(null);
  const selectedOwner = props.owners.find((person) => person.id === assignmentOwnerID);
  const withCertificate = props.inventoryIDs.some((id) => id.startsWith("certificate/"));
  const [movesAlong, setMovesAlong] = useState<{ shown: Identity[]; more: number }>({ shown: [], more: 0 });
  const [certificateOnly, setCertificateOnly] = useState(false);
  const idsKey = props.inventoryIDs.join(",");
  useEffect(() => {
    setMovesAlong({ shown: [], more: 0 });
    if (!canSubmit || !withCertificate || !assignmentOwnerID) return;
    let current = true;
    void (async () => {
      try {
        const body = { owner_id: assignmentOwnerID, inventory_ids: idsKey.split(","), reason: "preview", preview: true };
        const preview = await api.assignOwnership(body, newIdempotencyKey(), reviewer);
        const found = preview.also_assigned ?? [];
        const named = await Promise.all(found.slice(0, 10).map((id) => api.getIdentity(id.replace(/^identity\//, ""))));
        if (current) setMovesAlong({ shown: named, more: Math.max(0, found.length - 10) });
      } catch {
        // The preview only informs; the assignment itself still reports every refusal.
      }
    })();
    return () => {
      current = false;
    };
  }, [canSubmit, withCertificate, assignmentOwnerID, idsKey, reviewer]);
  if (!canSubmit) return null;
  async function submitAssignment() {
    if (!reviewer || !canSubmit) return;
    if (!assignmentOwnerID || props.inventoryIDs.length === 0 || props.inventoryIDs.length > 100 || !assignmentReason.trim()) {
      setAssignmentError(t("owners.cockpit.assignment.validation"));
      return;
    }
    setAssignmentBusy(true);
    setAssignmentError(null);
    try {
      const input = {
        owner_id: assignmentOwnerID,
        inventory_ids: props.inventoryIDs,
        reason: assignmentReason.trim(),
        ...(certificateOnly && movesAlong.shown.length > 0 ? { certificate_only: true } : {}),
      };
      const body = JSON.stringify(input);
      if (attempt.current?.body !== body) attempt.current = { body, key: newIdempotencyKey() };
      const result = await api.assignOwnership(input, attempt.current.key, reviewer);
      const owner = props.owners.find((candidate) => candidate.id === result.owner_id);
      void queryClient.invalidateQueries({ queryKey: ["owners"] });
      void queryClient.invalidateQueries({ queryKey: ["ownership-attribution"] });
      void queryClient.invalidateQueries({ queryKey: ["unowned-identities"] });
      void queryClient.invalidateQueries({ queryKey: ["certificates"] });
      toast({
        kind: "success",
        title:
          result.assigned.length === 1
            ? t("owners.cockpit.assignment.success.one", { owner: owner?.name ?? result.owner_id })
            : t("owners.cockpit.assignment.success", { count: String(result.assigned.length), owner: owner?.name ?? result.owner_id }),
      });
      props.onAssigned(result.owner_id);
    } catch (err) {
      setAssignmentError(err instanceof Error ? err.message : String(err));
    } finally {
      setAssignmentBusy(false);
    }
  }
  return (
    <Dialog
      open
      onClose={() => {
        if (!assignmentBusy) props.onClose();
      }}
      titleId="ownership-assignment-title"
      panelClassName="fixed left-1/2 top-1/2 grid max-h-[calc(100dvh-2rem)] w-[min(92vw,34rem)] -translate-x-1/2 -translate-y-1/2 gap-4 overflow-y-auto rounded-panel border border-border bg-card p-5 shadow-elevation3"
    >
      <form
        className="grid gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          void submitAssignment();
        }}
      >
        <div>
          <h2 id="ownership-assignment-title" className="text-title font-semibold">
            {t("owners.cockpit.assignment.title")}
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">
            {props.inventoryIDs.length === 1
              ? t("owners.cockpit.assignment.body.one")
              : t("owners.cockpit.assignment.body", { count: String(props.inventoryIDs.length) })}
          </p>
        </div>
        {props.currentOwners && (
          <p className="text-sm" data-testid="current-owners">
            {props.currentOwners.length > 0
              ? t("owners.cockpit.assignment.current", { names: props.currentOwners.join(", ") })
              : t("owners.cockpit.assignment.currentNone")}
          </p>
        )}
        {props.owners.length === 0 ? (
          <div className="rounded-control border border-dashed border-border p-4 text-sm">
            <p>{props.peopleOnly ? t("owners.cockpit.assignment.noPeople") : t("owners.cockpit.assignment.noOwners")}</p>
            {props.onCreateOwner ? (
              <Button type="button" className="mt-3" variant="outline" onClick={props.onCreateOwner}>
                {t("owners.readiness.create")}
              </Button>
            ) : (
              <Link to="/owners" className="mt-3 inline-block underline">
                {t("certificates.manageDirectoryOwners")}
              </Link>
            )}
          </div>
        ) : (
          <label className="grid gap-1 text-body font-medium" htmlFor="ownership-assignment-owner">
            {t("owners.cockpit.assignment.owner")}
            <Select
              id="ownership-assignment-owner"
              className="font-normal"
              value={assignmentOwnerID}
              onChange={(event) => setAssignmentOwnerID(event.target.value)}
              required
            >
              {!props.defaultOwnerID && <option value="">{t("certImport.chooseOwner")}</option>}
              {props.owners.map((owner) => (
                <option key={owner.id} value={owner.id}>
                  {owner.name} · {owner.kind} · {owner.environment || t("owners.cockpit.scope.unrecorded")}
                </option>
              ))}
            </Select>
          </label>
        )}
        {selectedOwner && (props.includesCertificate || props.inventoryIDs.some((id) => id.startsWith("certificate/"))) && (
          <OwnerExpiryCheck owner={selectedOwner} showLink />
        )}
        {(props.includesCertificate || props.inventoryIDs.some((id) => id.startsWith("certificate/"))) && (
          <p className="text-sm text-muted-foreground">{t("owners.cockpit.assignment.together")}</p>
        )}
        {movesAlong.shown.length > 0 && (
          <div className="text-sm" data-testid="moves-along">
            <p className="font-medium">{t("owners.cockpit.assignment.alongside")}</p>
            <ul className="mt-1 list-disc ps-5 text-muted-foreground">
              {movesAlong.shown.map((identity) => (
                <li key={identity.id}>
                  {identity.name} · {identity.kind}
                </li>
              ))}
              {movesAlong.more > 0 && <li>{t("owners.cockpit.assignment.alongsideMore", { count: String(movesAlong.more) })}</li>}
            </ul>
            <label className="mt-2 flex items-start gap-2">
              <input type="checkbox" className="mt-0.5" checked={certificateOnly} onChange={(event) => setCertificateOnly(event.target.checked)} />
              <span>{t("owners.cockpit.assignment.certificateOnly")}</span>
            </label>
          </div>
        )}
        <label className="grid gap-1 text-body font-medium" htmlFor="ownership-assignment-reason">
          {t("owners.cockpit.assignment.reason")}
          <Textarea
            id="ownership-assignment-reason"
            className="min-h-24 font-normal"
            value={assignmentReason}
            onChange={(event) => setAssignmentReason(event.target.value)}
            maxLength={2000}
            required
          />
        </label>
        {assignmentError && <p className="text-sm font-medium text-risk-critical">{assignmentError}</p>}
        <div className="flex flex-wrap justify-end gap-2">
          <Button type="button" variant="ghost" disabled={assignmentBusy} onClick={() => props.onClose()}>
            {t("source.cancel.19766ed6cc")}
          </Button>
          <Button type="submit" disabled={assignmentBusy || props.owners.length === 0}>
            {t("owners.design.assign")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
