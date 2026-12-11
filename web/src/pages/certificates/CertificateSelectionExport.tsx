import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";

export function CertificateSelectionExport({ ids, account }: { ids: string[]; account: { tenant_id: string; subject: string } }) {
  const { t } = useTranslation();
  const request = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [receipt, setReceipt] = useState("");
  useEffect(() => () => request.current?.abort(), []);

  async function download() {
    if (request.current || ids.length === 0 || ids.length > 100) return;
    const controller = new AbortController();
    request.current = controller;
    setBusy(true);
    setError("");
    setReceipt("");
    try {
      const file = await api.exportSelectedCertificates(ids, account, controller.signal);
      controller.signal.throwIfAborted();
      if (
        file.records.length !== ids.length ||
        file.certificates.length !== ids.length ||
        file.records.some((row, i) => row.certificate_id !== ids[i] || row.fingerprint_sha256 !== file.certificates[i].fingerprint_sha256)
      )
        throw new Error(t("certificates.selectionExportMismatch"));
      const url = URL.createObjectURL(new Blob([JSON.stringify(file)], { type: "application/json" }));
      const link = document.createElement("a");
      try {
        link.href = url;
        link.download = "trstctl-certificate-inventory.json";
        document.body.appendChild(link);
        link.click();
      } finally {
        link.remove();
        URL.revokeObjectURL(url);
      }
      setReceipt(t("certificates.selectionExportResult", { count: ids.length, held: file.certificates.filter((row) => row.inventory_only).length }));
    } catch (err) {
      if (!controller.signal.aborted) setError(err instanceof Error ? err.message : t("certificates.selectionExportError"));
    } finally {
      request.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <>
      <Button size="sm" type="button" variant="outline" loading={busy} disabled={ids.length === 0 || ids.length > 100} onClick={() => void download()}>
        {t("certificates.selectionExport")}
      </Button>
      {ids.length > 100 && <span>{t("certificates.selectionExportLimit")}</span>}
      {error && <span role="alert">{error}</span>}
      {receipt && <span role="status">{receipt}</span>}
    </>
  );
}
