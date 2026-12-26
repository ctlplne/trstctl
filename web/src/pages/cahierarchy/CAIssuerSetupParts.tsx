import { useRef, useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import vaultOperatorConfig from "./vaultOperatorConfig.json";
import { X } from "lucide-react";
import { Dialog } from "@/components/Dialog";
import { ScrollableRegion } from "@/components/ScrollableTableRegion";
import { Button } from "@/components/ui/button";
import { translateNow as t } from "@/i18n/I18nProvider";
import type { IssuerTypeConfig } from "@/lib/issuerCatalog";
import { CACheck } from "./CACheckParts";
import { CAExampleSetup } from "./CAExampleParts";
import { caExamples } from "./caExamples";

function VaultSetup() {
  const { user } = useAuth();
  const tenant = user?.tenant_id ?? "";
  if (!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(tenant) || tenant === "00000000-0000-0000-0000-000000000000") {
    return <p role="alert">{t("enrollSetup.invalidTenant")}</p>;
  }
  return <VaultExample key={tenant} tenant={tenant} />;
}

function VaultExample({ tenant }: { tenant: string }) {
  const [result, setResult] = useState<"idle" | "copying" | "copied" | "failed">("idle");
  const text = JSON.stringify({ external_cas: [{ ...vaultOperatorConfig.external_cas[0], tenant_id: tenant }] }, null, 2);
  async function copy() {
    setResult("copying");
    try {
      await navigator.clipboard.writeText(text);
      setResult("copied");
    } catch {
      setResult("failed");
    }
  }
  return (
    <>
      <p className="text-sm">{t("caSetup.vaultExample")}</p>
      <p className="text-sm break-words">{t("vaultSetup.workspace", { tenant })}</p>
      <ScrollableRegion label={t("vaultSetup.example")} className="max-h-64 overflow-y-auto bg-muted/40">
        <pre data-testid="vault-operator-config" className="p-3 font-mono text-xs">
          {text}
        </pre>
      </ScrollableRegion>
      <Button type="button" className="justify-self-start" variant="outline" disabled={result === "copying"} onClick={() => void copy()}>
        {t("vaultSetup.copy")}
      </Button>
      {result === "copied" && <p role="status">{t("vaultSetup.copied")}</p>}
      {result === "failed" && <p role="alert">{t("vaultSetup.failed")}</p>}
      <p className="text-sm">{t("vaultSetup.verify")}</p>
      <pre className="whitespace-pre-wrap break-all rounded-control bg-muted p-2 text-caption">
        <code>{"TRSTCTL_CONFIG_FILE=/etc/trstctl/config.json trstctl --check-config --expect-external-ca vault-prod"}</code>
      </pre>
      <p className="text-sm">{t("vaultSetup.prove")}</p>
    </>
  );
}

/** Setup selects a real operator configuration or a protected local-CA flow.
 * It never substitutes a metadata-only issuer mutation for either operation. */
export function IssuerSetupDialog({
  type,
  onClose,
  onCreateLocal,
}: {
  type: IssuerTypeConfig;
  onClose: () => void;
  onCreateLocal: (kind: "root" | "intermediate") => void;
}) {
  const closeRef = useRef<HTMLButtonElement>(null);
  return (
    <Dialog
      open
      onClose={onClose}
      titleId="issuer-create-heading"
      descriptionId="issuer-create-description"
      initialFocusRef={closeRef}
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      overlayClassName="absolute inset-0 bg-black/55"
      panelClassName="relative max-h-[min(42rem,calc(100vh-2rem))] w-full max-w-3xl overflow-y-auto rounded-panel border border-border bg-card shadow-elevation2"
    >
      <header className="flex items-center justify-between gap-3 border-b border-border px-5 py-4">
        <h2 id="issuer-create-heading" className="text-title font-semibold">
          {t("source.configure.6defafa2ca")} {type.name} {t("source.issuer.535c6f8eb5")}
        </h2>
        <Button ref={closeRef} type="button" variant="ghost" size="icon" onClick={onClose} aria-label={t("source.close.issuer.form.b40f6c2037")}>
          <X className="h-4 w-4" aria-hidden="true" />
        </Button>
      </header>
      <div className="grid gap-4 p-5">
        <p id="issuer-create-description">{t(type.internal ? "caSetup.localBoundary" : "caSetup.operatorBoundary")}</p>
        {type.internal ? (
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" onClick={() => onCreateLocal("root")}>
              {t("parity.createRootCa_94fb33")}
            </Button>
            <Button type="button" variant="outline" onClick={() => onCreateLocal("intermediate")}>
              {t("parity.createIntermediateCa_829ab7")}
            </Button>
          </div>
        ) : (
          <>
            <ol className="list-decimal space-y-3 pl-5 text-sm">
              <li>{t("caSetup.configure")}</li>
              <li>{t("caSetup.trust")}</li>
              <li>{t("caSetup.restart")}</li>
              <li>{t("caSetup.verify")}</li>
            </ol>
            {type.id === "VaultPKI" && (
              <>
                <VaultSetup />
                <CACheck id="vault-prod" name="vault-prod" />
              </>
            )}
            {caExamples[type.id] && <CAExampleSetup key={type.id} example={caExamples[type.id]} />}
            <p className="text-sm text-muted-foreground">{t("caSetup.reference")}</p>
          </>
        )}
      </div>
      <footer className="flex justify-end gap-2 border-t border-border px-5 py-4">
        <Button type="button" variant="outline" onClick={onClose}>
          {t("source.cancel.19766ed6cc")}
        </Button>
      </footer>
    </Dialog>
  );
}
