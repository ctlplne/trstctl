// SPDX-License-Identifier: BUSL-1.1

import { useRef, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { api, type TenantSetupChecklist } from "@/lib/api";
import { useCapabilities, useCapabilityExecution } from "@/lib/capabilities";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { useTranslation } from "@/i18n/I18nProvider";
import { singleOperatorQueryKey } from "@/components/SingleOperatorApproval";
import { SecretChangePolicy } from "@/components/SecretChangePolicy";
import { RenewalPolicy } from "@/pages/connectors/DestinationFields";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";

interface Props {
  checklist: TenantSetupChecklist | null;
  readError: string | null;
  canConfigure: boolean;
  preview: boolean;
  onRetry: () => void;
  onSaving: (busy: boolean) => void;
  onSaved: (value: TenantSetupChecklist) => void;
  onContinue: () => void;
}

export function OrganizationStep({ checklist, readError, canConfigure, preview, onRetry, onSaving, onSaved, onContinue }: Props) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const governance = useApiQuery(singleOperatorQueryKey, () => api.singleOperator(), { enabled: !preview, retry: false });
  const [draftName, setDraftName] = useState<string | null>(null);
  const [choice, setChoice] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const rename = useRef<{ name: string; key: string } | null>(null);
  const approval = useRef<{ enabled: boolean; key: string } | null>(null);
  const policy = governance.data;
  const { error: catalogError } = useCapabilities();
  const secretList = useCapabilityExecution("F63", "listSecrets");
  // Older hosts can omit the approval field too. Only an explicit capability
  // result can explain a missing policy as a disabled store.
  const storeOff =
    policy?.secret_change_approval_required === undefined &&
    !catalogError &&
    !secretList.checking &&
    secretList.unavailable?.code === "dependency_not_configured";
  const name = draftName ?? checklist?.organization_name ?? "";
  const selection = choice ?? (policy?.configured ? policy.enabled : null);

  async function save(event: FormEvent) {
    event.preventDefault();
    if (!checklist || !policy || !canConfigure || busy) return;
    // An unanswered question left approvals waiting for a second person, whom a one-person
    // installation does not have.
    if (policy.available && selection === null) return;
    setBusy(true);
    onSaving(true);
    setError("");
    try {
      const trimmed = name.trim();
      if (trimmed !== checklist.organization_name || !checklist.organization_named) {
        if (rename.current?.name !== trimmed) rename.current = { name: trimmed, key: newIdempotencyKey() };
        onSaved(await api.renameTenant(trimmed, rename.current.key, checklist.edit_revision));
        rename.current = null;
      }
      if (policy.available && choice !== null && (choice !== policy.enabled || !policy.configured)) {
        if (approval.current?.enabled !== choice) approval.current = { enabled: choice, key: newIdempotencyKey() };
        const saved = await api.putSingleOperator({ enabled: choice }, approval.current.key);
        queryClient.setQueryData(singleOperatorQueryKey, saved);
        approval.current = null;
      }
      onContinue();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
      onSaving(false);
    }
  }

  if (preview) return <p>{t("wizard.organization.preview")}</p>;
  if (readError || governance.error) {
    return (
      <div className="space-y-2">
        <p role="alert">{readError ?? governance.error}</p>
        <Button
          type="button"
          variant="outline"
          onClick={() => {
            onRetry();
            governance.refetch();
          }}
        >
          {t("wizard.organization.retry")}
        </Button>
      </div>
    );
  }
  if (!checklist || !policy) return <p role="status">{t("wizard.organization.loading")}</p>;
  return (
    <form onSubmit={(event) => void save(event)} className="grid gap-4">
      <label className="grid gap-1 text-sm font-medium">
        {t("wizard.organization.name")}
        <Input value={name} required disabled={!canConfigure || busy} onChange={(event) => setDraftName(event.target.value)} />
      </label>
      <div className="grid gap-2 text-sm">
        <label className="grid gap-1 font-medium">
          {t("wizard.organization.approvers")}
          <Select
            aria-describedby="setup-approval-help"
            required
            disabled={!canConfigure || busy || !policy.available}
            value={!policy.available || selection === false ? "others" : selection === true ? "self" : ""}
            onChange={(event) => setChoice(event.target.value === "self")}
          >
            {policy.available && (
              <option value="" disabled>
                {t("wizard.organization.choose")}
              </option>
            )}
            {policy.available && <option value="self">{t("wizard.organization.justMe")}</option>}
            <option value="others">{t("wizard.organization.others")}</option>
          </Select>
        </label>
        <p id="setup-approval-help" className="text-muted-foreground">
          {t("wizard.organization.reviewScope")} {policy.available ? t("wizard.organization.approvalHelp") : t("singleOperator.unavailable")}
        </p>
        {storeOff ? (
          <div className="grid max-w-3xl gap-1">
            <p className="font-medium">{t("secrets.store.off")}</p>
            <p className="text-muted-foreground">{t("wizard.organization.optionalStore")}</p>
            <Link to="/secrets" target="_blank" rel="noopener noreferrer" className="justify-self-start font-medium underline underline-offset-2">
              {t("renewal.cloudStore")}
            </Link>
          </div>
        ) : (
          <SecretChangePolicy required={policy.secret_change_approval_required} />
        )}
      </div>
      <RenewalPolicy setup />
      {canConfigure ? (
        <Button type="submit" className="justify-self-start" disabled={busy || !name.trim() || (policy.available && selection === null)}>
          {t("wizard.organization.save")}
        </Button>
      ) : (
        <p className="text-sm">{t("singleOperator.adminOnly")}</p>
      )}
      {error && (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}
    </form>
  );
}
