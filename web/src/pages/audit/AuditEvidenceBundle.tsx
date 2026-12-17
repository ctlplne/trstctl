import { useLayoutEffect, useRef } from "react";
import { buttonVariants } from "@/components/ui/button";
import { translateNow, useTranslation } from "@/i18n/I18nProvider";
import type { AuditBundle } from "@/lib/api";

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

  const artifact = `${JSON.stringify(bundle, null, 2)}\n`;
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
          <dd>{policy ? t("audit.export.policyScope") : translateNow("source.current.filters.4e3b0ba1cb")}</dd>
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
        <code className="mt-2 block wrap-anywhere rounded-control bg-muted p-3 text-xs">trstctl-cli audit verification-keys &gt; audit.jwks.json</code>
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
