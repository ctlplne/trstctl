import { useId, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type PKISecretLeafRecovery } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useQueryClient } from "@/lib/query";

type Source = "managed_ca" | "pki_secret";

const pemPlaceholder = "-----BEGIN CERTIFICATE-----";

/**
 * MissingCertificateRecovery adds a certificate that an older mint recorded by
 * serial number only. The operator supplies the public certificate; the server
 * accepts it only when the issuing CA signed it and a mint recorded its serial.
 */
export function MissingCertificateRecovery({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const id = useId();
  const [source, setSource] = useState<Source>("managed_ca");
  const [pem, setPEM] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [added, setAdded] = useState<PKISecretLeafRecovery | null>(null);
  // A retry of the same request keeps its key, so a lost answer cannot add the row twice.
  const attempt = useRef<{ body: string; key: string } | null>(null);

  async function readFile(file?: File) {
    if (!file) return;
    if (file.size > 64 * 1024) {
      setError(t("certImport.recover.tooLarge"));
      return;
    }
    setError(null);
    setPEM(await file.text());
  }

  async function submit() {
    const body = pem.trim();
    if (!body.includes("BEGIN CERTIFICATE") || body.includes("PRIVATE KEY")) {
      setError(t("certImport.recover.notCertificate"));
      return;
    }
    setBusy(true);
    setError(null);
    setAdded(null);
    try {
      const sent = `${source}:${body}`;
      if (attempt.current?.body !== sent) attempt.current = { body: sent, key: newIdempotencyKey() };
      setAdded(await api.recoverCertificateFromPEM(source, body, attempt.current.key));
      setPEM("");
      void queryClient.invalidateQueries({ queryKey: ["certificates"] });
    } catch (cause) {
      setError(apiProblemMessage(cause, t("certImport.recover.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <details className="border-t border-border pt-4">
      <summary className="cursor-pointer font-semibold">{t("certImport.recover.heading")}</summary>
      <div className="mt-3 grid gap-3">
        <p className="text-sm text-muted-foreground">{t("certImport.recover.help")}</p>
        {!canWrite && <p className="text-sm text-muted-foreground">{t("certImport.recover.needsPermission")}</p>}
        <label className="grid gap-1 text-sm font-medium" htmlFor={`${id}-source`}>
          {t("certImport.recover.source")}
          <Select id={`${id}-source`} className="font-normal" value={source} disabled={!canWrite} onChange={(event) => setSource(event.target.value as Source)}>
            <option value="managed_ca">{t("certImport.recover.sourceManagedCA")}</option>
            <option value="pki_secret">{t("certImport.recover.sourcePKISecret")}</option>
          </Select>
        </label>
        <label className="grid gap-1 text-sm font-medium" htmlFor={`${id}-pem`}>
          {t("certImport.recover.pem")}
          <Textarea
            id={`${id}-pem`}
            className="min-h-24 font-mono text-xs font-normal"
            value={pem}
            disabled={!canWrite}
            onChange={(event) => setPEM(event.target.value)}
            placeholder={pemPlaceholder}
          />
        </label>
        <label className="grid gap-1 text-sm font-medium" htmlFor={`${id}-file`}>
          {t("certImport.recover.file")}
          <Input
            id={`${id}-file`}
            type="file"
            accept=".pem,.crt,.cer,.txt"
            className="font-normal"
            disabled={!canWrite}
            onChange={(event) => void readFile(event.target.files?.[0])}
          />
        </label>
        <p className="text-caption text-muted-foreground">{t("certImport.recover.willHappen")}</p>
        {error && (
          <p role="alert" className="text-sm font-medium text-risk-critical">
            {error}
          </p>
        )}
        {added && (
          <p role="status" className="text-sm" data-testid="recovery-result">
            {t(added.already_recovered ? "certImport.recover.already" : "certImport.recover.added", { serial: added.serial })}{" "}
            <Link to="/certificates" className="font-semibold text-brand-accent hover:underline">
              {t("certImport.recover.open")}
            </Link>
          </p>
        )}
        <div>
          <Button type="button" variant="outline" loading={busy} disabled={busy || !canWrite || pem.trim() === ""} onClick={() => void submit()}>
            {t("certImport.recover.submit")}
          </Button>
        </div>
      </div>
    </details>
  );
}
