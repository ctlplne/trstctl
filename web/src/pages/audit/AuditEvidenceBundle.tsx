import { receivedText } from "@/lib/receivedText";
import { useLayoutEffect, useRef, useState } from "react";
import { Button, buttonVariants } from "@/components/ui/button";
import { translateNow, useTranslation } from "@/i18n/I18nProvider";
import type { AuditBundle } from "@/lib/api";
import { downloadSameOriginFile, signedRecords } from "@/lib/auditExport";

// A plain signed export carries Go's zero time. Preserve that canonical
// envelope for the verifier, but never show it as an authority assertion.
function timestampPresentation({ anchor, chain_head }: AuditBundle) {
  const asserted = anchor?.anchored_at;
  const issued = anchor?.token?.info?.gen_time;
  const hasTimestamp = Boolean(anchor?.kind || anchor?.token || (asserted && !asserted.startsWith("0001-01-01")));
  const matches =
    anchor?.kind === "rfc3161" &&
    anchor.token?.der &&
    chain_head &&
    anchor.chain_head === chain_head &&
    issued &&
    !issued.startsWith("0001-") &&
    Number.isFinite(Date.parse(issued)) &&
    issued === asserted;
  return { hasTimestamp, authorityTime: matches ? issued : undefined };
}

export function AuditEvidenceBundle({ bundle, policy = false }: { bundle: AuditBundle; policy?: boolean }) {
  const { t } = useTranslation();
  const download = useRef<HTMLAnchorElement>(null);
  useLayoutEffect(() => {
    download.current?.focus();
  }, [bundle]);

  const artifact = receivedText(bundle);
  const payload = `${bundle.format}: ${bundle.bundle}`;
  const filename = "audit-evidence.jws.json";
  const { hasTimestamp, authorityTime } = timestampPresentation(bundle);
  const verify = `trstctl-cli audit verify --artifact ${filename} --audit-jwks audit.jwks.json${hasTimestamp ? " --tsa-root tsa-root.pem --require-anchor" : ""}`;
  return (
    <section aria-labelledby="evidence-bundle-heading" className="ui-panel min-w-0 p-comfortable text-sm">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id="evidence-bundle-heading" className="text-title font-semibold">
          {translateNow("source.signed.evidence.bundle.ready.9ce177ede7")}
        </h2>
        <a ref={download} className={buttonVariants()} download={filename} href={`data:application/json;charset=utf-8,${encodeURIComponent(artifact)}`}>
          {policy ? t("audit.export.downloadAudit") : translateNow("source.download.signed.bundle.c6373a92cb")}
        </a>
      </div>
      <dl className="mt-3 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
        <div>
          <dt className="font-medium text-muted-foreground">{translateNow("source.format.2f343666aa")}</dt>
          <dd>{bundle.format}</dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{translateNow("source.bundle.bytes.842399751d")}</dt>
          <dd>{new TextEncoder().encode(artifact).byteLength}</dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{translateNow("source.scope.b073f6c68e")}</dt>
          <dd>{policy ? t("audit.export.policyScope") : t("audit.export.everyMatch")}</dd>
        </div>
        <div>
          <dt className="font-medium text-muted-foreground">{t("audit.export.anchorStatus")}</dt>
          <dd>{authorityTime ? t("audit.export.anchored") : hasTimestamp ? t("audit.export.checkProof") : t("audit.export.unanchored")}</dd>
        </div>
        {bundle.anchor?.kind && (
          <div>
            <dt className="font-medium text-muted-foreground">{t("audit.export.anchorKind")}</dt>
            <dd>{bundle.anchor.kind}</dd>
          </div>
        )}
        <div>
          <dt className="font-medium text-muted-foreground">{t("audit.export.anchoredAt")}</dt>
          <dd>{authorityTime ?? t(hasTimestamp ? "audit.export.unknownTime" : "audit.export.noTime")}</dd>
        </div>
        <div className="sm:col-span-2">
          <dt className="font-medium text-muted-foreground">{t("audit.export.chainHead")}</dt>
          <dd className="break-all font-mono text-xs">{bundle.chain_head || "—"}</dd>
        </div>
      </dl>
      <p className="mt-3 text-sm text-muted-foreground">
        {authorityTime ? t("audit.export.offlineReady") : hasTimestamp ? t("audit.export.incomplete") : t("audit.export.offlineMissing")}
      </p>
      {!hasTimestamp && bundle.anchor?.detail && <p className="mt-1 wrap-break-word text-muted-foreground">{bundle.anchor.detail}</p>}
      <details className="mt-3">
        <summary className="cursor-pointer font-medium">{t("audit.export.verifyOffline")}</summary>
        <p className="mt-2 max-w-3xl">{t("audit.export.trust")}</p>
        <VerificationKey />
        {hasTimestamp && <p className="mt-2 max-w-3xl">{t("audit.export.trustTSA")}</p>}
        <p className="mt-2 max-w-3xl">{t("audit.export.checkFile")}</p>
        <code className="mt-2 block wrap-anywhere rounded-control bg-muted p-3 text-xs">{verify}</code>
      </details>
      <details className="mt-3">
        <summary className="cursor-pointer font-medium">{t("audit.export.inspect")}</summary>
        <p className="mt-2 max-h-48 overflow-auto break-all rounded-control bg-muted p-3 font-mono text-xs">{payload}</p>
      </details>
    </section>
  );
}

/** The key that checks an export, for whoever may read the history: it needs no access key. */
function VerificationKey() {
  const { t } = useTranslation();
  const [failed, setFailed] = useState(false);
  return (
    <div className="mt-2 flex flex-wrap items-center gap-2">
      <Button
        type="button"
        size="sm"
        variant="outline"
        onClick={() => {
          setFailed(false);
          void downloadSameOriginFile("/api/v1/audit/verification-keys", "audit.jwks.json").catch(() => setFailed(true));
        }}
      >
        {t("audit.export.downloadKey")}
      </Button>
      {failed ? <span role="alert">{t("audit.export.keyFailed")}</span> : null}
    </div>
  );
}

const partFile = (index: number) => `audit-evidence.part-${String(index + 1).padStart(3, "0")}.json`;

/** The numbered signed parts of an export that one signature cannot hold. */
export function AuditEvidenceParts({ parts }: { parts: AuditBundle[] }) {
  const { t } = useTranslation();
  const list = useRef<HTMLUListElement>(null);
  const records = parts.reduce((sum, part) => sum + signedRecords(part).length, 0);
  const anchored = parts.every((part) => Boolean(part.anchor?.kind));
  const verify = `trstctl-cli audit verify --audit-jwks audit.jwks.json${parts.map((_, i) => ` --artifact ${partFile(i)}`).join("")}${anchored ? " --tsa-root tsa-root.pem --require-anchor" : ""}`;
  return (
    <section aria-labelledby="evidence-parts-heading" className="ui-panel min-w-0 p-comfortable text-sm">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 id="evidence-parts-heading" className="text-title font-semibold">
          {t("audit.export.partsReady", { count: String(parts.length), records: String(records) })}
        </h2>
        <Button type="button" onClick={() => list.current?.querySelectorAll("a").forEach((link) => link.click())}>
          {t("audit.export.downloadParts")}
        </Button>
      </div>
      <p className="mt-2 max-w-3xl text-muted-foreground">{t("audit.export.partsWhy")}</p>
      <ul ref={list} className="mt-3 grid gap-1">
        {parts.map((part, index) => (
          <li key={partFile(index)}>
            <a
              className="font-medium text-link underline"
              download={partFile(index)}
              href={`data:application/json;charset=utf-8,${encodeURIComponent(receivedText(part))}`}
            >
              {partFile(index)}
            </a>
          </li>
        ))}
      </ul>
      <p className="mt-3 max-w-3xl">{t("audit.export.trust")}</p>
      <VerificationKey />
      <p className="mt-2 max-w-3xl">{t("audit.export.checkParts")}</p>
      <code className="mt-2 block wrap-anywhere rounded-control bg-muted p-3 text-xs">{verify}</code>
    </section>
  );
}
