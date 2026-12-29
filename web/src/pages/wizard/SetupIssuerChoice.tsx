import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type SetupIssuerSelection, type TenantSetupChecklist } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery } from "@/lib/query";
import { rootCeremonyRequest } from "@/lib/rootCeremony";

const SetupRootCeremony = lazy(() => import("./SetupRootCeremony").then((module) => ({ default: module.SetupRootCeremony })));
type Props = {
  user: { tenant_id: string; subject: string; email?: string };
  checklist: TenantSetupChecklist;
  canConfigure: boolean;
  onSaved: (next: TenantSetupChecklist) => void;
  onEditing: (editing: boolean) => void;
};

export function SetupIssuerChoice({ user, checklist, canConfigure, onSaved, onEditing }: Props) {
  const { t } = useTranslation();
  const [path, setPath] = useState<"root" | "existing" | null>(null);
  const [selected, setSelected] = useState("");
  const [error, setError] = useState("");
  const [rootWorking, setRootWorking] = useState(false);
  const [busy, setBusy] = useState(false);
  const request = useRef<{ choice: SetupIssuerSelection; key: string } | null>(null);
  const issuers = useApiQuery(["setup-available-authorities", user.tenant_id, user.subject], () => api.issuanceRequestIssuers(), {
    enabled: canConfigure && path === "existing",
    retry: false,
  });
  const options = (issuers.data?.items ?? []).filter(
    (item) => (item.source === "private" && item.availability === "active") || (item.source === "external" && item.availability === "available"),
  );
  const option = options.find((item) => item.source + ":" + item.id === selected);
  // The server keeps the root ceremony this person started. Show it again after a
  // reload instead of the bare choice, which looked as if nothing had happened.
  const openRoot = useApiQuery(
    ["setup-open-root", user.tenant_id, user.subject],
    () => api.previewCACeremony({ ...rootCeremonyRequest, find_existing_root: true }),
    { enabled: canConfigure && !checklist.setup_issuer_source && path === null, retry: false },
  );
  const existingRoot = openRoot.data?.existing_root_ceremony?.id;
  const resumed = useRef(false);
  useEffect(() => {
    if (!existingRoot || resumed.current || path !== null) return;
    resumed.current = true;
    setPath("root");
    onEditing(true);
  }, [existingRoot, onEditing, path]);
  function choose(next: "root" | "existing") {
    setError("");
    setPath(next);
    onEditing(true);
  }
  async function save(choice: SetupIssuerSelection) {
    if (!canConfigure || busy) return;
    setBusy(true);
    setError("");
    onEditing(true);
    if (request.current?.choice.source !== choice.source || request.current.choice.id !== choice.id) {
      request.current = { choice, key: newIdempotencyKey() };
    }
    try {
      const saved = await api.selectSetupIssuer({ ...choice, edit_revision: checklist.edit_revision }, request.current.key);
      if (saved?.setup_issuer_source !== choice.source || (saved.setup_issuer_id ?? "") !== choice.id) {
        throw new Error(t("wizard.authority.selectMismatch"));
      }
      onSaved(saved);
      setPath(null);
      setSelected("");
      request.current = null;
      onEditing(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      throw err;
    } finally {
      setBusy(false);
    }
  }
  return (
    <section aria-labelledby="setup-authority-choice" className="grid gap-3 rounded-panel border border-border p-4">
      <h3 id="setup-authority-choice" className="text-title font-semibold">
        {t("wizard.authority.heading")}
      </h3>
      <p className="text-sm text-muted-foreground">{t("wizard.authority.description")}</p>
      {checklist.setup_issuer_source && (
        <p role="status">
          {checklist.setup_issuer_source === "deferred"
            ? t("wizard.authority.deferred")
            : t("wizard.authority.selection", { source: checklist.setup_issuer_source, id: checklist.setup_issuer_id ?? "" })}
        </p>
      )}
      {canConfigure && (
        <div className="flex flex-wrap gap-2">
          <Button type="button" variant="outline" disabled={busy || rootWorking} onClick={() => choose("root")}>
            {t("wizard.authority.chooseRoot")}
          </Button>
          <Button type="button" variant="outline" disabled={busy || rootWorking} onClick={() => choose("existing")}>
            {t("wizard.authority.existing")}
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={busy || rootWorking}
            onClick={() => void save({ source: "deferred", id: "" }).catch(() => undefined)}
          >
            {t("wizard.authority.decideLater")}
          </Button>
        </div>
      )}
      {canConfigure && path === "root" && (
        <Suspense fallback={null}>
          <SetupRootCeremony
            key={JSON.stringify([user.tenant_id, user.subject])}
            user={user}
            onWorking={setRootWorking}
            onSelect={(id) => save({ source: "private", id })}
          />
        </Suspense>
      )}
      {canConfigure && path === "existing" && (
        <>
          <Link to="/ca-hierarchy?tab=imports" className="text-link underline">
            {t("wizard.authority.configureExisting")}
          </Link>
          <label className="grid gap-1 text-sm">
            {t("wizard.authority.existingLabel")}
            <Select value={selected} disabled={busy || issuers.fetching || Boolean(issuers.error)} onChange={(event) => setSelected(event.target.value)}>
              <option value="">{t("wizard.authority.chooseExisting")}</option>
              {options.map((item) => (
                <option key={item.source + ":" + item.id} value={item.source + ":" + item.id}>
                  {item.name} · {item.source} · {item.id}
                </option>
              ))}
            </Select>
          </label>
          {issuers.error ? <p role="alert">{issuers.error}</p> : !issuers.loading && options.length === 0 && <p>{t("wizard.authority.none")}</p>}
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" disabled={busy || issuers.fetching} onClick={issuers.refetch}>
              {t("wizard.authority.refreshExisting")}
            </Button>
            <Button
              type="button"
              disabled={busy || issuers.fetching || Boolean(issuers.error) || !option}
              onClick={() => {
                if (option?.source === "private" || option?.source === "external") void save({ source: option.source, id: option.id }).catch(() => undefined);
              }}
            >
              {t("wizard.authority.selectExisting")}
            </Button>
          </div>
        </>
      )}
      {error && path !== "root" && <p role="alert">{error}</p>}
    </section>
  );
}
