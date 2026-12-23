import { useState } from "react";
import { Copy, Download } from "lucide-react";
import { ErrorState } from "@/components/StatePrimitives";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import type { CodeSigningKeyCSR } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";
import { downloadText } from "@/lib/downloadText";
import { createCodeSigningKeyCSR } from "@/lib/heldActionsApi";
import { useRetryKey } from "@/lib/useRetryKey";

/** A certificate request that a managed code-signing key signs inside the signer.
 * The private key never leaves the signer; only the request comes back. */
export function CodeSigningKeyCSRForm() {
  const { t } = useTranslation();
  const canCreate = useCan("keys:write");
  const [keyId, setKeyId] = useState("");
  const [commonName, setCommonName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<CodeSigningKeyCSR | null>(null);
  const [copied, setCopied] = useState<"copied" | "failed" | null>(null);
  const key = useRetryKey();

  async function create() {
    const body = { common_name: commonName.trim() };
    setBusy(true);
    setError(null);
    setResult(null);
    setCopied(null);
    try {
      setResult(await createCodeSigningKeyCSR(keyId.trim(), body, key.keyFor({ keyId: keyId.trim(), ...body })));
      key.finish();
    } catch (err) {
      setError(apiProblemMessage(err, t("codesign.csr.failed")));
    } finally {
      setBusy(false);
    }
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(result?.csr_pem ?? "");
      setCopied("copied");
    } catch {
      setCopied("failed");
    }
  }

  return (
    <div className="grid gap-3">
      <p className="text-sm text-muted-foreground">{t("codesign.csr.explain")}</p>
      {!canCreate ? <p className="text-sm text-muted-foreground">{t("codesign.csr.needsPermission")}</p> : null}
      <div className="flex flex-wrap items-end gap-3">
        <Field label={t("codesign.csr.keyId")} description={t("codesign.csr.keyIdHelp")}>
          {(control) => <Input {...control} value={keyId} autoComplete="off" disabled={!canCreate} onChange={(event) => setKeyId(event.target.value)} />}
        </Field>
        <Field label={t("codesign.csr.commonName")} description={t("codesign.csr.commonNameHelp")}>
          {(control) => (
            <Input
              {...control}
              value={commonName}
              maxLength={64}
              autoComplete="off"
              disabled={!canCreate}
              onChange={(event) => setCommonName(event.target.value)}
            />
          )}
        </Field>
        <Button type="button" disabled={!canCreate || busy || keyId.trim() === "" || commonName.trim() === ""} loading={busy} onClick={() => void create()}>
          {t("codesign.csr.create")}
        </Button>
      </div>
      {error ? <ErrorState title={t("codesign.csr.failed")}>{error}</ErrorState> : null}
      {result ? (
        <div className="grid gap-2">
          <p role="status">{t("codesign.csr.done", { keyId: result.key_id })}</p>
          <Textarea readOnly aria-label={t("codesign.csr.pemLabel")} value={result.csr_pem} className="min-h-32 font-mono text-xs" />
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" size="sm" variant="outline" onClick={() => void copy()}>
              <Copy className="h-4 w-4" aria-hidden="true" />
              {t("codesign.csr.copy")}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => downloadText(`${result.key_id}.csr.pem`, result.csr_pem, "application/x-pem-file")}
            >
              <Download className="h-4 w-4" aria-hidden="true" />
              {t("codesign.csr.download")}
            </Button>
            <span role="status" className="text-xs text-muted-foreground">
              {copied === "copied" ? t("codesign.csr.copied") : copied === "failed" ? t("codesign.csr.copyFailed") : ""}
            </span>
          </div>
          <p className="text-caption text-muted-foreground">{t("codesign.csr.next")}</p>
        </div>
      ) : null}
    </div>
  );
}
