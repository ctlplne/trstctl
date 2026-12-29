import { useRef, useState } from "react";
import { Trash2 } from "lucide-react";
import { Dialog } from "@/components/Dialog";
import { ErrorState, UnavailableState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import type { TransitKey } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { deleteTransitKey, trimTransitKey } from "@/lib/transitRetireApi";
import { useRetryKey } from "@/lib/useRetryKey";

type Action = "trim" | "delete";

/** Destroying key versions or a whole key is the one Transit action that cannot
 * be undone: data encrypted under what is destroyed can never be read again.
 * It sits apart from create and rotate, behind its own permission and a typed
 * confirmation. */
export function TransitRetirePanel({
  keys,
  canApprove,
  onTrimmed,
  onDeleted,
}: {
  keys: readonly TransitKey[];
  canApprove: boolean;
  onTrimmed: (key: TransitKey) => void;
  onDeleted: (name: string) => void;
}) {
  const { t } = useTranslation();
  const [selected, setSelected] = useState("");
  const [action, setAction] = useState<Action | null>(null);
  const [minVersion, setMinVersion] = useState("");
  const [typedName, setTypedName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const submitting = useRef(false);
  const openerRef = useRef<HTMLButtonElement>(null);
  const retry = useRetryKey();

  const key = keys.find((candidate) => candidate.name === selected) ?? null;
  const oldest = key?.min_available_version ?? 1;
  const versionChoices = key ? Array.from({ length: Math.max(0, key.version - oldest) }, (_, index) => oldest + 1 + index) : [];
  const typedMatches = key !== null && typedName === key.name;

  function open(next: Action, opener: HTMLButtonElement) {
    openerRef.current = opener;
    setAction(next);
    setTypedName("");
    setError(null);
    setNotice(null);
    setMinVersion(String(versionChoices[versionChoices.length - 1] ?? ""));
  }

  function close() {
    if (busy) return;
    setAction(null);
    setError(null);
  }

  async function confirm() {
    if (!key || !action || !typedMatches || submitting.current) return;
    submitting.current = true;
    setBusy(true);
    setError(null);
    try {
      if (action === "trim") {
        const request = { name: key.name, min_available_version: Number(minVersion) };
        const trimmed = await trimTransitKey(request, retry.keyFor(["trim", request]));
        retry.finish();
        onTrimmed(trimmed);
        setNotice(t("secrets.transit.retire.trimmedNotice", { name: trimmed.name, version: request.min_available_version }));
      } else {
        const request = { name: key.name, confirm_name: typedName };
        await deleteTransitKey(request, retry.keyFor(["delete", request]));
        retry.finish();
        onDeleted(key.name);
        setSelected("");
        setNotice(t("secrets.transit.retire.deletedNotice", { name: key.name }));
      }
      setAction(null);
    } catch (failure) {
      setError(apiProblemMessage(failure, t(action === "trim" ? "secrets.transit.retire.trimFailed" : "secrets.transit.retire.deleteFailed")));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle>{t("secrets.transit.retire.heading")}</CardTitle>
          <p className="text-sm text-muted-foreground">{t("secrets.transit.retire.description")}</p>
        </CardHeader>
        <CardContent className="grid gap-4">
          {!canApprove ? (
            <UnavailableState title={t("secrets.transit.retire.blockedTitle")}>{t("secrets.transit.retire.blockedDetail")}</UnavailableState>
          ) : keys.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("secrets.transit.retire.noKeys")}</p>
          ) : (
            <>
              <Field label={t("secrets.transit.retire.key")}>
                {(control) => (
                  <Select {...control} value={selected} onChange={(event) => setSelected(event.target.value)}>
                    <option value="">{t("secrets.transit.selectKey")}</option>
                    {keys.map((candidate) => (
                      <option key={candidate.name} value={candidate.name}>
                        {candidate.name}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
              {key ? <p className="text-sm text-muted-foreground">{t("secrets.transit.retire.kept", { oldest, current: key.version })}</p> : null}
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  variant="destructive-outline"
                  disabled={!key || versionChoices.length === 0}
                  onClick={(event) => open("trim", event.currentTarget)}
                >
                  <Trash2 className="h-4 w-4" aria-hidden="true" />
                  {t("secrets.transit.retire.trimAction")}
                </Button>
                <Button type="button" variant="destructive-outline" disabled={!key} onClick={(event) => open("delete", event.currentTarget)}>
                  <Trash2 className="h-4 w-4" aria-hidden="true" />
                  {t("secrets.transit.retire.deleteAction")}
                </Button>
              </div>
              {key && versionChoices.length === 0 ? <p className="text-caption text-muted-foreground">{t("secrets.transit.retire.nothingOlder")}</p> : null}
            </>
          )}
          {notice ? (
            <p role="status" className="rounded-control border border-status-success/30 bg-status-success/10 p-3 text-sm">
              {notice}
            </p>
          ) : null}
        </CardContent>
      </Card>

      <Dialog
        open={action !== null && key !== null}
        onClose={close}
        titleId="transit-retire-title"
        descriptionId="transit-retire-description"
        role="alertdialog"
        returnFocusRef={openerRef}
      >
        {key && action ? (
          <>
            <div className="grid gap-1">
              <h2 id="transit-retire-title" className="text-title font-semibold">
                {action === "trim" ? t("secrets.transit.retire.trimTitle", { name: key.name }) : t("secrets.transit.retire.deleteTitle", { name: key.name })}
              </h2>
              <p id="transit-retire-description" className="text-sm text-muted-foreground">
                {action === "trim" ? t("secrets.transit.retire.trimWarning") : t("secrets.transit.retire.deleteWarning")}
              </p>
            </div>
            {action === "trim" ? (
              <>
                <Field label={t("secrets.transit.retire.minVersion")} description={t("secrets.transit.retire.minVersionHelp")}>
                  {(control) => (
                    <Select {...control} value={minVersion} onChange={(event) => setMinVersion(event.target.value)}>
                      {versionChoices.map((version) => (
                        <option key={version} value={version}>
                          {version}
                        </option>
                      ))}
                    </Select>
                  )}
                </Field>
                <p className="text-sm">
                  {t("secrets.transit.retire.trimEffect", { first: oldest, last: Number(minVersion) - 1, from: minVersion, current: key.version })}
                </p>
              </>
            ) : (
              <p className="text-sm">{t("secrets.transit.retire.deleteEffect", { count: key.version - oldest + 1 })}</p>
            )}
            <Field label={t("secrets.transit.retire.typeName")} description={t("secrets.transit.retire.typeNameHelp", { name: key.name })} required>
              {(control) => (
                <Input {...control} value={typedName} onChange={(event) => setTypedName(event.target.value)} autoComplete="off" spellCheck={false} />
              )}
            </Field>
            {error ? <ErrorState title={t("secrets.transit.retire.refused")}>{error}</ErrorState> : null}
            <div className="flex flex-wrap justify-end gap-2">
              <Button type="button" variant="outline" onClick={close} disabled={busy}>
                {t("secrets.transit.retire.cancel")}
              </Button>
              <Button type="button" variant="destructive" loading={busy} disabled={!typedMatches || busy} onClick={() => void confirm()}>
                {action === "trim" ? t("secrets.transit.retire.trimConfirm") : t("secrets.transit.retire.deleteConfirm")}
              </Button>
            </div>
          </>
        ) : null}
      </Dialog>
    </>
  );
}
