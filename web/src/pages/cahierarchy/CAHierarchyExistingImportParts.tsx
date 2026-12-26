import { CeremonyApprovalStep } from "./CeremonyApprovalStep";
import { ShieldCheck } from "lucide-react";
import { ErrorState } from "@/components/StatePrimitives";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import type { CAKeyCeremony, CAAuthority, CACeremonyStartRequest } from "@/lib/api";
import type { CAExistingImportCSR } from "@/lib/api-types.gen";
import { KeyValue, LabeledInput, LabeledSelect, OfflineSpecFields, type OfflineCAForm } from "./CAHierarchyFormParts";

export type ExistingCAForm = OfflineCAForm & { parentID: string; signerHandle: string; issuerCertificatePEM: string };

// ExistingCAImportMode: a fresh signer key with a CSR for the external issuer,
// a key the signer already holds, or the CA's existing private key sealed on
// the operator's machine and taken into signer custody (A128).
export type ExistingCAImportMode = "prepare" | "preprovisioned" | "keyimport";

export function ExistingCAImportWorkflow({
  authorities,
  busy,
  ceremony,
  ceremonyID,
  error,
  form,
  imported,
  mode,
  preparation,
  onCeremonyIDChange,
  onFormChange,
  onImport,
  onModeChange,
  onPrepare,
  onReadPreparation,
  onStartCeremony,
  spec,
}: {
  authorities: CAAuthority[];
  busy: boolean;
  ceremony: CAKeyCeremony | null;
  ceremonyID: string;
  error: string | null;
  form: ExistingCAForm;
  imported: CAAuthority | null;
  mode: ExistingCAImportMode;
  preparation: CAExistingImportCSR | null;
  onCeremonyIDChange: (value: string) => void;
  onFormChange: (patch: Partial<ExistingCAForm>) => void;
  onImport: () => void;
  onModeChange: (mode: ExistingCAImportMode) => void;
  onPrepare: () => void;
  onReadPreparation: () => void;
  onStartCeremony: () => void;
  spec: NonNullable<CACeremonyStartRequest["spec"]>;
}) {
  const { t } = useTranslation();
  const prepared = mode === "prepare";
  const keyImport = mode === "keyimport";
  const ready =
    form.commonName.trim() !== "" &&
    (prepared ? form.issuerCertificatePEM.trim() !== "" : form.certificatePEM.trim() !== "" && (keyImport || form.signerHandle.trim() !== ""));
  const importReady =
    !keyImport &&
    form.certificatePEM.trim() !== "" &&
    ceremonyID.trim() !== "" &&
    (prepared ? preparation?.ceremony_id === ceremonyID.trim() : form.signerHandle.trim() !== "");
  const parents = authorities.filter((authority) => authority.status === "active");

  return (
    <section aria-labelledby="existing-ca-import-heading" className="grid gap-3 border-y border-border py-4">
      <div className="flex items-start gap-3">
        <ShieldCheck className="mt-1 h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
        <div>
          <h2 id="existing-ca-import-heading" className="text-title font-semibold">
            {t("caHierarchy.existing.heading")}
          </h2>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("caHierarchy.existing.description")}</p>
        </div>
      </div>
      {error && <ErrorState title={t("caHierarchy.existing.errorTitle")}>{error}</ErrorState>}
      <section aria-labelledby="existing-ca-form-heading" className="ui-panel p-comfortable text-sm">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 id="existing-ca-form-heading" className="text-title font-semibold">
              {t("caHierarchy.existing.formHeading")}
            </h3>
            {imported && <p className="mt-1 font-mono text-xs">{imported.id}</p>}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="button" size="sm" variant="outline" onClick={onStartCeremony} disabled={busy || !ready}>
              {t("caHierarchy.existing.startCeremony")}
            </Button>
            {prepared && (
              <>
                <Button type="button" size="sm" variant="outline" onClick={onPrepare} disabled={busy || !ready || !ceremonyID.trim()}>
                  {t("caHierarchy.existing.prepareCSR")}
                </Button>
                <Button type="button" size="sm" variant="outline" onClick={onReadPreparation} disabled={busy || !ceremonyID.trim()}>
                  {t("caHierarchy.existing.readCSR")}
                </Button>
              </>
            )}
            {!keyImport && (
              <Button type="button" size="sm" onClick={onImport} disabled={busy || !importReady}>
                {t("caHierarchy.existing.import")}
              </Button>
            )}
          </div>
        </div>
        <div className="mt-4 grid gap-4">
          <LabeledSelect
            id="existing-ca-import-mode"
            label={t("caHierarchy.existing.mode")}
            value={mode}
            onChange={(value) => onModeChange(value as ExistingCAImportMode)}
          >
            <option value="prepare">{t("caHierarchy.existing.prepareMode")}</option>
            <option value="preprovisioned">{t("caHierarchy.existing.preprovisionedMode")}</option>
            <option value="keyimport">{t("caHierarchy.existing.keyImportMode")}</option>
          </LabeledSelect>
          <OfflineSpecFields
            commonNameId="existing-ca-common-name"
            dnsDomainsId="existing-ca-dns-domains"
            form={form}
            maxPathLenId="existing-ca-max-path-len"
            onChange={onFormChange}
            ttlDaysId="existing-ca-ttl-days"
          />
          <LabeledSelect
            id="existing-ca-parent-id"
            label={t("caHierarchy.existing.parentAuthority")}
            value={form.parentID}
            onChange={(value) => onFormChange({ parentID: value })}
          >
            <option value="">{t("caHierarchy.existing.noRegisteredParent")}</option>
            {parents.map((authority) => (
              <option key={authority.id} value={authority.id}>
                {authority.common_name} ({authority.id})
              </option>
            ))}
          </LabeledSelect>
          <p className="text-sm text-muted-foreground">{t("caHierarchy.existing.parentHelp")}</p>
          {prepared ? (
            <>
              <div className="grid gap-2">
                <label className="text-sm font-medium" htmlFor="existing-ca-issuer-chain">
                  {t("caHierarchy.existing.issuerChainPEM")}
                </label>
                <textarea
                  id="existing-ca-issuer-chain"
                  rows={6}
                  value={form.issuerCertificatePEM}
                  onChange={(event) => onFormChange({ issuerCertificatePEM: event.target.value })}
                  className="min-h-36 rounded-control border border-border bg-background px-3 py-2 font-mono text-xs outline-hidden transition-colors placeholder:text-muted-foreground focus:border-focus focus:ring-2 focus:ring-focus/20"
                  placeholder={t("caHierarchy.offline.placeholderCertificate")}
                />
              </div>
              {preparation && (
                <div className="grid gap-2">
                  <KeyValue label={t("caHierarchy.offline.signerHandle")} value={preparation.signer_handle} mono />
                  <KeyValue label={t("caHierarchy.existing.issuerDigest")} value={preparation.issuer_sha256} mono />
                  <label className="text-sm font-medium" htmlFor="existing-ca-public-csr">
                    {t("caHierarchy.existing.publicCSR")}
                  </label>
                  <textarea
                    id="existing-ca-public-csr"
                    rows={6}
                    value={preparation.csr_pem}
                    readOnly
                    className="min-h-36 rounded-control border border-border bg-muted px-3 py-2 font-mono text-xs"
                  />
                </div>
              )}
            </>
          ) : keyImport ? (
            <p className="text-sm text-muted-foreground">{t("caHierarchy.existing.keyImportHelp")}</p>
          ) : (
            <LabeledInput
              id="existing-ca-signer-handle"
              label={t("caHierarchy.offline.signerHandle")}
              value={form.signerHandle}
              required
              onChange={(value) => onFormChange({ signerHandle: value })}
              placeholder={t("caHierarchy.existing.placeholderSignerHandle")}
            />
          )}
          <div className="grid gap-2">
            <label className="text-sm font-medium" htmlFor="existing-ca-chain">
              {prepared ? t("caHierarchy.existing.signedChainPEM") : t("caHierarchy.existing.chainPEM")}
            </label>
            <textarea
              id="existing-ca-chain"
              rows={6}
              value={form.certificatePEM}
              onChange={(event) => onFormChange({ certificatePEM: event.target.value })}
              className="min-h-36 rounded-control border border-border bg-background px-3 py-2 font-mono text-xs outline-hidden transition-colors placeholder:text-muted-foreground focus:border-focus focus:ring-2 focus:ring-focus/20"
              placeholder={t("caHierarchy.offline.placeholderCertificate")}
            />
          </div>
          <LabeledInput
            id="existing-ca-ceremony-id"
            label={t("caHierarchy.existing.ceremonyID")}
            value={ceremonyID}
            onChange={onCeremonyIDChange}
            placeholder={t("caHierarchy.existing.placeholderCeremonyID")}
          />
          <CeremonyApprovalStep ceremony={ceremony} ceremonyID={ceremonyID} />
          {keyImport && ceremonyID.trim() !== "" && <KeyImportSteps ceremonyID={ceremonyID.trim()} form={form} spec={spec} />}
          {imported && (
            <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <KeyValue label={t("caHierarchy.offline.commonName")} value={imported.common_name} />
              <KeyValue label={t("caHierarchy.existing.kind")} value={imported.kind} />
              <KeyValue label={t("caHierarchy.existing.parentAuthority")} value={imported.parent_id || "-"} mono />
              <KeyValue label={t("caHierarchy.offline.signerHandle")} value={imported.signer_handle || "-"} mono />
              <KeyValue label={t("caHierarchy.existing.serial")} value={imported.serial || "-"} mono />
            </dl>
          )}
        </div>
      </section>
    </section>
  );
}

// KeyImportSteps finishes an import_ca_key ceremony from the operator's
// machine: the private key is sealed there, so the console hands over the
// request body and the three commands rather than ever handling the key.
function KeyImportSteps({ ceremonyID, form, spec }: { ceremonyID: string; form: ExistingCAForm; spec: NonNullable<CACeremonyStartRequest["spec"]> }) {
  const { t } = useTranslation();
  const request = {
    ceremony_id: ceremonyID,
    certificate_pem: form.certificatePEM.trim(),
    ...(form.parentID.trim() ? { parent_id: form.parentID.trim() } : {}),
    spec,
  };
  const commands = [
    "trstctl-cli ca authorities key-offer -f import.json > offer.json",
    'trstctl-cli ca authorities wrap-key --offer offer.json --key ca-key.pem --request import.json --tenant-id "$tenant_id" --signer-fingerprint "$signer_fingerprint" --out import-sealed.json',
    "trstctl-cli ca authorities import-key -f import-sealed.json",
  ];
  function download() {
    const blob = new Blob([JSON.stringify(request, null, 2) + "\n"], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "import.json";
    link.click();
    URL.revokeObjectURL(url);
  }
  return (
    <section aria-labelledby="existing-ca-key-import-steps" className="grid gap-2 rounded-control border border-border p-3">
      <h4 id="existing-ca-key-import-steps" className="font-semibold">
        {t("caHierarchy.existing.keyImportSteps")}
      </h4>
      <p className="text-sm text-muted-foreground">{t("caHierarchy.existing.keyImportStepsHelp")}</p>
      <pre className="overflow-auto rounded-control bg-muted p-3 font-mono text-xs">{commands.join("\n")}</pre>
      <div>
        <Button type="button" size="sm" variant="outline" onClick={download}>
          {t("caHierarchy.existing.keyImportDownload")}
        </Button>
      </div>
    </section>
  );
}
