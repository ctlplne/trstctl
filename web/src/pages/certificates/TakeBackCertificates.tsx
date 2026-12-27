import { useId, useRef, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type CertificateTakeBackResult } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery, useQueryClient } from "@/lib/query";

const maxFileBytes = 8 * 1024 * 1024;
const pemPlaceholder = "-----BEGIN CERTIFICATE-----";

type Item = CertificateTakeBackResult["items"][number];

const outcomeText = {
  taken_back: "takeBack.outcome.takenBack",
  already_in_inventory: "takeBack.outcome.already",
  refused: "takeBack.outcome.refused",
} as const;

/**
 * TakeBackCertificates records again the certificates that the installation
 * signed and no longer knows, for example after a restore from a backup, so
 * that they can be checked and revoked.
 */
export function TakeBackCertificates({ canWrite, canRevoke }: { canWrite: boolean; canRevoke: boolean }) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const id = useId();
  const linked = useLocation().hash === "#take-back";
  const [pem, setPEM] = useState("");
  const [exports, setExports] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<CertificateTakeBackResult | null>(null);
  // A retry of the same request keeps its key, so a lost answer is answered again.
  const attempt = useRef<{ sent: string; key: string } | null>(null);

  async function readFiles(files: FileList | null): Promise<string[]> {
    const chosen = Array.from(files ?? []);
    if (chosen.some((file) => file.size > maxFileBytes)) {
      setError(t("takeBack.tooLarge"));
      return [];
    }
    setError(null);
    return Promise.all(chosen.map((file) => file.text()));
  }

  async function submit() {
    const certificates = pem.trim();
    if (certificates.includes("PRIVATE KEY")) {
      setError(t("takeBack.noKeys"));
      return;
    }
    const request = { certificates_pem: certificates || undefined, audit_exports: exports.length > 0 ? exports : undefined };
    const sent = JSON.stringify(request);
    if (attempt.current?.sent !== sent) attempt.current = { sent, key: newIdempotencyKey() };
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await api.takeBackCertificates(request, attempt.current.key));
      void queryClient.invalidateQueries({ queryKey: ["certificates"] });
    } catch (cause) {
      setError(apiProblemMessage(cause, t("takeBack.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <details id="take-back" className="mb-6 rounded-panel border border-border p-4" open={linked || undefined}>
      <summary className="cursor-pointer font-semibold">{t("takeBack.heading")}</summary>
      <div className="mt-3 grid gap-3">
        <p className="text-sm text-muted-foreground">{t("takeBack.help")}</p>
        {!canWrite && <p className="text-sm text-muted-foreground">{t("takeBack.needsPermission")}</p>}
        <label className="grid gap-1 text-sm font-medium" htmlFor={`${id}-exports`}>
          {t("takeBack.exports")}
          <Input
            id={`${id}-exports`}
            type="file"
            multiple
            accept=".json,.jws,.txt"
            className="font-normal"
            disabled={!canWrite}
            onChange={(event) => void readFiles(event.target.files).then(setExports)}
          />
        </label>
        <label className="grid gap-1 text-sm font-medium" htmlFor={`${id}-files`}>
          {t("takeBack.files")}
          <Input
            id={`${id}-files`}
            type="file"
            multiple
            accept=".pem,.crt,.cer,.txt"
            className="font-normal"
            disabled={!canWrite}
            onChange={(event) => void readFiles(event.target.files).then((texts) => setPEM(texts.join("\n")))}
          />
        </label>
        <label className="grid gap-1 text-sm font-medium" htmlFor={`${id}-pem`}>
          {t("takeBack.pem")}
          <Textarea
            id={`${id}-pem`}
            className="min-h-24 font-mono text-xs font-normal"
            value={pem}
            disabled={!canWrite}
            onChange={(event) => setPEM(event.target.value)}
            placeholder={pemPlaceholder}
          />
        </label>
        {error && (
          <p role="alert" className="text-sm font-medium text-risk-critical">
            {error}
          </p>
        )}
        {result && <TakeBackResultList result={result} />}
        <div>
          <Button
            type="button"
            variant="outline"
            loading={busy}
            disabled={busy || !canWrite || (pem.trim() === "" && exports.length === 0)}
            onClick={() => void submit()}
          >
            {t("takeBack.submit")}
          </Button>
        </div>
        {canRevoke && <SerialRevocation />}
      </div>
    </details>
  );
}

function TakeBackResultList({ result }: { result: CertificateTakeBackResult }) {
  const { t } = useTranslation();
  return (
    <div role="status" className="grid gap-2 text-sm">
      <p className="font-semibold">{t("takeBack.summary", { taken: result.taken_back, known: result.already_in_inventory, refused: result.refused })}</p>
      {result.taken_back > 0 && <p>{t("takeBack.next")}</p>}
      <ul className="grid max-h-72 gap-1 overflow-y-auto wrap-anywhere">
        {result.items.map((item: Item) => (
          <li key={item.fingerprint}>
            <strong>{t(outcomeText[item.outcome])}</strong> {item.subject} <code className="text-xs">{item.serial}</code>
            {item.revoked_at && (
              <span className="block font-medium">{t("takeBack.revoked", { date: item.revoked_at.slice(0, 10), reason: item.revocation_reason ?? "" })}</span>
            )}
            {item.newer_certificate_id ? (
              <span className="block text-muted-foreground">
                {t("takeBack.newerTwin", { serial: item.newer_serial ?? "" })}{" "}
                <Link className="underline" to={`/certificates?certificate=${encodeURIComponent(item.certificate_id ?? "")}`}>
                  {t("takeBack.openThis")}
                </Link>{" "}
                <Link className="underline" to={`/certificates?certificate=${encodeURIComponent(item.newer_certificate_id)}`}>
                  {t("takeBack.openNewer")}
                </Link>
              </span>
            ) : (
              item.detail && <span className="block text-muted-foreground">{item.detail}</span>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

// SerialRevocation revokes a number of a private CA when no copy of the certificate is left.
function SerialRevocation() {
  const { t } = useTranslation();
  const id = useId();
  const [open, setOpen] = useState(false);
  const authorities = useApiQuery(["ca-authorities", "serial-revocation"], () => api.caAuthorities(), { enabled: open });
  const [caID, setCAID] = useState("");
  const [serial, setSerial] = useState("");
  const [confirmSerial, setConfirmSerial] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ error: boolean; text: string } | null>(null);
  const attempt = useRef<{ sent: string; key: string } | null>(null);
  const signing = (authorities.data?.items ?? []).filter((ca) => ca.signer_handle);

  async function submit() {
    const input = { serial: serial.trim(), confirm_serial: confirmSerial.trim(), reason: "keyCompromise" };
    const sent = JSON.stringify([caID, input]);
    if (attempt.current?.sent !== sent) attempt.current = { sent, key: newIdempotencyKey() };
    setBusy(true);
    setMessage(null);
    try {
      const revoked = await api.revokeCASerial(caID, input, attempt.current.key);
      setMessage({ error: false, text: t("takeBack.serial.done", { serial: revoked.serial }) });
    } catch (cause) {
      setMessage({ error: true, text: apiProblemMessage(cause, t("takeBack.serial.failed")) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <details className="border-t border-border pt-3" onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary className="cursor-pointer font-medium">{t("takeBack.serial.heading")}</summary>
      <div className="mt-3 grid gap-3">
        <p className="text-sm text-muted-foreground">{t("takeBack.serial.help")}</p>
        <label className="grid gap-1 text-sm font-medium" htmlFor={`${id}-ca`}>
          {t("takeBack.serial.ca")}
          <Select id={`${id}-ca`} className="font-normal" value={caID} onChange={(event) => setCAID(event.target.value)}>
            <option value="">{t("takeBack.serial.chooseCA")}</option>
            {signing.map((ca) => (
              <option key={ca.id} value={ca.id}>
                {ca.common_name}
              </option>
            ))}
          </Select>
        </label>
        <label className="grid gap-1 text-sm font-medium" htmlFor={`${id}-serial`}>
          {t("takeBack.serial.number")}
          <Input id={`${id}-serial`} className="font-mono font-normal" value={serial} onChange={(event) => setSerial(event.target.value)} autoComplete="off" />
        </label>
        <label className="grid gap-1 text-sm font-medium" htmlFor={`${id}-confirm`}>
          {t("takeBack.serial.confirm")}
          <Input
            id={`${id}-confirm`}
            className="font-mono font-normal"
            value={confirmSerial}
            onChange={(event) => setConfirmSerial(event.target.value)}
            autoComplete="off"
          />
        </label>
        {message && (
          <p role={message.error ? "alert" : "status"} className={message.error ? "text-sm font-medium text-risk-critical" : "text-sm"}>
            {message.text}
          </p>
        )}
        <div>
          <Button
            type="button"
            variant="destructive"
            loading={busy}
            disabled={busy || !caID || serial.trim() === "" || serial.trim() !== confirmSerial.trim()}
            onClick={() => void submit()}
          >
            {t("takeBack.serial.submit")}
          </Button>
        </div>
      </div>
    </details>
  );
}
