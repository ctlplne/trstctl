/* eslint-disable jsx-a11y/no-noninteractive-tabindex -- The named table overflow region needs keyboard focus for horizontal scrolling. */
import { useState } from "react";
import { api, type PAMAccessTemplate, type PAMAccessTemplateRequest, type PAMFolder } from "@/lib/api";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { useRetryKey } from "@/lib/useRetryKey";
import { useTranslation } from "@/i18n/I18nProvider";
import { Dialog } from "@/components/Dialog";
import { ErrorState, UnavailableState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";

const FRESH_SIGN_IN_WINDOWS = [0, 300, 900, 3600];
// The same names the server accepts for a template and for a folder, so one
// name serves both.
const TEMPLATE_NAME = /^[a-z0-9][a-z0-9_-]{0,63}$/;

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** The rules a template sets, in one sentence. */
export function useTemplateSummary() {
  const { t } = useTranslation();
  return (template: PAMAccessTemplate) =>
    t("admin.access.templates.summary", {
      approvals: template.required_approvals,
      minutes: Math.round(template.max_ttl_seconds / 60),
      recording: template.require_recording ? t("admin.access.folders.required") : t("admin.access.folders.optional"),
    });
}

/** Make or change an access template: the reason a request records, how many
 * people approve it, how long access lasts and whether it is recorded. */
export function PAMTemplateDialog({
  template,
  onClose,
  onSaved,
}: {
  template?: PAMAccessTemplate;
  onClose: () => void;
  onSaved: (saved: PAMAccessTemplate) => Promise<void> | void;
}) {
  const { t } = useTranslation();
  const retry = useRetryKey();
  const [name, setName] = useState(template?.name ?? "");
  const [reason, setReason] = useState(template?.reason ?? "");
  const [approvals, setApprovals] = useState(String(template?.required_approvals ?? 1));
  const [minutes, setMinutes] = useState(String(template ? Math.round(template.max_ttl_seconds / 60) : 30));
  const [recording, setRecording] = useState(template?.require_recording ?? false);
  const [freshSignIn, setFreshSignIn] = useState(template?.reauthenticate_within_seconds ?? 0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const windows = FRESH_SIGN_IN_WINDOWS.includes(freshSignIn) ? FRESH_SIGN_IN_WINDOWS : [...FRESH_SIGN_IN_WINDOWS, freshSignIn];
  const nameValid = TEMPLATE_NAME.test(name.trim());

  async function save() {
    const unchangedLength = template && Math.round(template.max_ttl_seconds / 60) === Number(minutes);
    const input: PAMAccessTemplateRequest = {
      // A change keeps what this form does not show, such as command rules.
      ...template,
      name: name.trim(),
      reason: reason.trim(),
      required_approvals: Number(approvals),
      max_ttl_seconds: unchangedLength ? template.max_ttl_seconds : Number(minutes) * 60,
      require_recording: recording,
      reauthenticate_within_seconds: freshSignIn,
    };
    setBusy(true);
    setError(null);
    try {
      const key = retry.keyFor(input);
      const saved = template ? await api.updatePAMTemplate(template.id, input, key) : await api.createPAMTemplate(input, key);
      retry.finish();
      await onSaved(saved);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog
      open
      onClose={() => {
        if (!busy) onClose();
      }}
      titleId="pam-template-heading"
      descriptionId="pam-template-description"
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative max-h-[calc(100vh-2rem)] w-full max-w-lg overflow-y-auto rounded-panel border border-border bg-card p-5 shadow-elevation2"
    >
      <h2 id="pam-template-heading" className="text-title font-semibold">
        {t(template ? "admin.access.templates.edit" : "admin.access.templates.make")}
      </h2>
      <p id="pam-template-description" className="mt-2 text-sm text-muted-foreground">
        {t("admin.access.templates.decides")}
      </p>
      <form
        className="mt-4 grid gap-3"
        onSubmit={(event) => {
          event.preventDefault();
          void save();
        }}
      >
        {error ? (
          <ErrorState title={t("admin.access.templates.saveFailed")}>
            <p>{error}</p>
          </ErrorState>
        ) : null}
        <Field
          label={t("admin.access.templates.name")}
          description={t("admin.access.templates.nameHelp")}
          error={name && !nameValid ? t("admin.access.targetIdHelp") : undefined}
          required
        >
          {(control) => <Input {...control} value={name} onChange={(event) => setName(event.target.value)} required />}
        </Field>
        <Field label={t("admin.access.templates.reason")} description={t("admin.access.templates.reasonHelp")} required>
          {(control) => <Input {...control} value={reason} onChange={(event) => setReason(event.target.value)} maxLength={500} required />}
        </Field>
        <Field label={t("admin.access.templates.approvals")} description={t("admin.access.templates.approvalsHelp")} required>
          {(control) => <Input {...control} type="number" min={1} max={10} value={approvals} onChange={(event) => setApprovals(event.target.value)} required />}
        </Field>
        <Field label={t("admin.access.templates.minutes")} description={t("admin.access.templates.minutesHelp")} required>
          {(control) => <Input {...control} type="number" min={1} value={minutes} onChange={(event) => setMinutes(event.target.value)} required />}
        </Field>
        <label className="flex items-center gap-2 text-sm">
          <Checkbox checked={recording} onChange={(event) => setRecording(event.target.checked)} />
          {t("admin.access.templates.recording")}
        </label>
        <p className="text-caption text-muted-foreground">{t("admin.access.templates.recordingHelp")}</p>
        <Field label={t("admin.access.folders.freshSignIn")}>
          {(control) => (
            <Select {...control} value={String(freshSignIn)} onChange={(event) => setFreshSignIn(Number(event.target.value))}>
              {windows.map((seconds) => (
                <option key={seconds} value={String(seconds)}>
                  {seconds === 0
                    ? t("admin.access.folders.freshSignInNone")
                    : t("admin.access.folders.freshSignInWithin", { minutes: Math.round(seconds / 60) })}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <div className="flex justify-end gap-2">
          <Button type="button" variant="ghost" disabled={busy} onClick={onClose}>
            {t("admin.access.templates.cancel")}
          </Button>
          <Button type="submit" disabled={busy || !nameValid || !reason.trim()}>
            {t("admin.access.templates.save")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** The access templates, with what each one decides and the folders that use
 * it. A target takes a template through its folder. */
export function PAMTemplatesPanel({ canManage }: { canManage: boolean }) {
  const { t } = useTranslation();
  const cache = useQueryClient();
  const summary = useTemplateSummary();
  const retry = useRetryKey();
  const templates = useApiQuery(["pam-templates"], api.pamTemplates, { retry: false });
  const folders = useApiQuery(["pam-folders"], api.pamFolders, { retry: false });
  const [editing, setEditing] = useState<PAMAccessTemplate | "new" | null>(null);
  const [deleting, setDeleting] = useState<PAMAccessTemplate | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const usedBy = (id: string) => (folders.data?.items ?? []).filter((folder: PAMFolder) => folder.template_id === id).map((folder) => folder.name);
  const items = templates.data?.items ?? [];

  async function remove() {
    if (!deleting) return;
    setBusy(true);
    setError(null);
    try {
      await api.deletePAMTemplate(deleting.id, retry.keyFor(["delete", deleting.id]));
      retry.finish();
      await cache.invalidateQueries({ queryKey: ["pam-templates"] });
      setNotice(t("admin.access.templates.deleted", { name: deleting.name }));
      setDeleting(null);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="pam-templates-heading" className="grid gap-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 id="pam-templates-heading" className="text-body font-semibold">
          {t("admin.access.templates.heading")}
        </h3>
        {canManage ? (
          <Button type="button" size="sm" variant="outline" onClick={() => setEditing("new")}>
            {t("admin.access.templates.make")}
          </Button>
        ) : null}
      </div>
      <p className="text-caption text-muted-foreground">{t("admin.access.templates.decides")}</p>
      {notice ? (
        <p role="status" className="text-sm">
          {notice}
        </p>
      ) : null}
      {templates.error ? (
        <ErrorState title={t("admin.access.templates.loadFailed")}>
          <Button type="button" variant="outline" size="sm" onClick={() => templates.refetch()}>
            {t("admin.access.retry")}
          </Button>
        </ErrorState>
      ) : null}
      {templates.data && !items.length ? <UnavailableState title={t("admin.access.templates.none")} /> : null}
      {items.length ? (
        <div
          role="region"
          aria-label={t("admin.access.templates.table")}
          tabIndex={0}
          className="max-w-full overflow-x-auto rounded-panel border border-border"
        >
          <table className="ui-table min-w-176">
            <thead>
              <tr>
                <th scope="col">{t("admin.access.templates.name")}</th>
                <th scope="col">{t("admin.access.templates.reason")}</th>
                <th scope="col">{t("admin.access.templates.rules")}</th>
                <th scope="col">{t("admin.access.templates.usedBy")}</th>
                <th scope="col">{t("admin.access.targetAction")}</th>
              </tr>
            </thead>
            <tbody>
              {items.map((template) => (
                <tr key={template.id}>
                  <td className="font-mono text-xs">{template.name}</td>
                  <td>{template.reason}</td>
                  <td>{summary(template)}</td>
                  <td>{usedBy(template.id).join(", ") || t("admin.access.templates.unused")}</td>
                  <td className="flex flex-wrap gap-2">
                    {canManage ? (
                      <>
                        <Button
                          type="button"
                          size="sm"
                          variant="outline"
                          aria-label={t("admin.access.templates.editFor", { name: template.name })}
                          onClick={() => setEditing(template)}
                        >
                          {t("admin.access.templates.editAction")}
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="destructive-outline"
                          aria-label={t("admin.access.templates.deleteFor", { name: template.name })}
                          onClick={() => {
                            setError(null);
                            setDeleting(template);
                          }}
                        >
                          {t("admin.access.templates.deleteAction")}
                        </Button>
                      </>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      {editing ? (
        <PAMTemplateDialog
          template={editing === "new" ? undefined : editing}
          onClose={() => setEditing(null)}
          onSaved={async (saved) => {
            setEditing(null);
            setNotice(t("admin.access.templates.saved", { name: saved.name }));
            await cache.invalidateQueries({ queryKey: ["pam-templates"] });
          }}
        />
      ) : null}
      <Dialog
        open={deleting !== null}
        onClose={() => {
          if (!busy) setDeleting(null);
        }}
        titleId="pam-template-delete-heading"
        className="fixed inset-0 z-50 flex items-center justify-center p-4"
        overlayClassName="absolute inset-0 bg-black/55"
        panelClassName="relative w-full max-w-lg rounded-panel border border-border bg-card p-5 shadow-elevation2"
      >
        <h2 id="pam-template-delete-heading" className="text-title font-semibold">
          {t("admin.access.templates.deleteFor", { name: deleting?.name ?? "" })}
        </h2>
        <p className="mt-2 text-sm">{t("admin.access.templates.deleteHelp")}</p>
        {deleting && usedBy(deleting.id).length ? (
          <p className="mt-2 text-sm text-status-warning">{t("admin.access.templates.deleteUsed", { folders: usedBy(deleting.id).join(", ") })}</p>
        ) : null}
        {error ? (
          <ErrorState title={t("admin.access.templates.deleteFailed")}>
            <p>{error}</p>
          </ErrorState>
        ) : null}
        <div className="mt-4 flex justify-end gap-2">
          <Button type="button" variant="ghost" disabled={busy} onClick={() => setDeleting(null)}>
            {t("admin.access.templates.cancel")}
          </Button>
          <Button type="button" variant="destructive" disabled={busy} onClick={() => void remove()}>
            {t("admin.access.templates.deleteAction")}
          </Button>
        </div>
      </Dialog>
    </section>
  );
}
