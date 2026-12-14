import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type Certificate } from "@/lib/api";

export function PublicCertificateDownload({ certificate }: { certificate: Certificate }) {
  const { t } = useTranslation();
  const request = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  useEffect(() => () => request.current?.abort(), []);

  const state = certificate.public_chain_state;
  if (!state) return null;
  if (state === "unavailable" || state === "inconsistent") {
    return (
      <p className="text-sm text-muted-foreground">
        {state === "unavailable" ? t("certificates.download.unavailable") : t("certificates.download.inconsistent")}
      </p>
    );
  }
  const leafOnly = state === "leaf_only";

  async function download() {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setBusy(true);
    setFailed(false);
    try {
      const saved = await api.getCertificate(certificate.id, { includePublicChain: true, signal: controller.signal });
      controller.signal.throwIfAborted();
      if (
        saved.tenant_id !== certificate.tenant_id ||
        saved.id !== certificate.id ||
        !saved.serial ||
        saved.serial !== certificate.serial ||
        !saved.fingerprint ||
        saved.fingerprint !== certificate.fingerprint ||
        saved.public_chain_state !== state ||
        !saved.certificate_pem
      ) {
        setFailed(true);
        return;
      }
      const url = URL.createObjectURL(new Blob([saved.certificate_pem], { type: "application/pem-certificate-chain" }));
      const link = document.createElement("a");
      try {
        link.href = url;
        link.download = `certificate-${certificate.id}${leafOnly ? "" : "-chain"}.pem`;
        document.body.appendChild(link);
        link.click();
      } finally {
        link.remove();
        URL.revokeObjectURL(url);
      }
    } catch {
      if (!controller.signal.aborted) setFailed(true);
    } finally {
      request.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <Button type="button" variant="outline" size="sm" loading={busy} onClick={() => void download()}>
        {leafOnly ? t("certificates.download.leaf") : t("certificates.download.chain")}
      </Button>
      <span className="text-muted-foreground">{leafOnly ? t("certificates.download.leafHint") : t("certificates.download.chainHint")}</span>
      {failed && <span role="alert">{t("certificates.download.failed")}</span>}
    </div>
  );
}
