import { useState } from "react";
import { CredentialChip } from "@/components/CredentialChip";
import { useTranslation } from "@/i18n/I18nProvider";
import type { ApplicationCatalogComparison } from "@/lib/api";
import type { TraceFiles } from "./traceFiles";

type Trace = NonNullable<ApplicationCatalogComparison["services"][number]["trace"]>;

export const traceReasons = {
  trace_calls_missing: "posture.trace.trace_calls_missing",
  trace_source_skipped: "posture.trace.trace_source_skipped",
  trace_input_missing: "posture.trace.trace_input_missing",
  trace_source_changed: "posture.trace.trace_source_changed",
  trace_library_unknown: "posture.trace.trace_library_unknown",
  trace_runtime_missing: "posture.trace.trace_runtime_missing",
  trace_tls_unconfirmed: "posture.trace.trace_tls_unconfirmed",
  trace_endpoint_changed: "posture.trace.trace_endpoint_changed",
  trace_image_changed: "posture.trace.trace_image_changed",
  trace_runtime_stale: "posture.trace.trace_runtime_stale",
} as const;

const reasons = {
  ...traceReasons,
  included: "posture.trace.included",
  linked: "posture.trace.linked",
  parse_error: "posture.trace.parse_error",
  unreadable: "posture.trace.unreadable",
  not_regular: "posture.trace.not_regular",
  too_large: "posture.trace.too_large",
} as const;
function explanation(key: string) {
  return Object.prototype.hasOwnProperty.call(reasons, key) ? reasons[key as keyof typeof reasons] : "posture.trace.unconfirmed";
}

function OriginalRecords({ files }: { files?: TraceFiles }) {
  const { t, formatDateTime } = useTranslation();
  if (!files) return <p className="text-caption text-muted-foreground">{t("posture.trace.unavailable")}</p>;
  const origin = { source: files.source, revision: files.revision };
  const items = [
    [t("posture.trace.sourceReport"), files.source_report],
    [t("posture.trace.buildRecord"), files.build_record],
    [t("posture.trace.runtimeRecord"), files.runtime_record],
  ] as const;
  return (
    <div className="grid gap-2">
      <h5 className="font-medium">{t("posture.trace.originals")}</h5>
      <p>{files.reviewer ? t("posture.trace.savedBy", { ...origin, reviewer: files.reviewer }) : t("posture.trace.previewFrom", origin)}</p>
      <p className="text-caption text-muted-foreground">{t("posture.trace.reportedBuild", { time: formatDateTime(files.built_at) })}</p>
      <dl className="grid min-w-0 gap-1">
        {items.map(([label, digest]) => (
          <div className="grid min-w-0 gap-1" key={label}>
            <dt className="font-medium">{label}</dt>
            <dd>
              <CredentialChip value={digest} label={label} fullValue />
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export function ServiceTrace({ value, files }: { value: Trace; files?: TraceFiles }) {
  const { t, formatDateTime } = useTranslation();
  const [open, setOpen] = useState(false);
  return (
    <>
      <p className="font-medium">{t("posture.trace.progress", { count: value.linked, total: value.targets.length })}</p>
      <details onToggle={(event) => setOpen(event.currentTarget.open)}>
        <summary className="cursor-pointer font-medium">{t("posture.trace.title")}</summary>
        {open && (
          <div className="mt-2 grid min-w-0 gap-3 rounded-control border border-border p-3 wrap-anywhere">
            <p className="text-caption text-muted-foreground">{t("posture.trace.scope")}</p>
            <OriginalRecords files={files} />
            <dl className="grid min-w-0 gap-1">
              <dt className="font-medium">{t("posture.trace.repository")}</dt>
              <dd>{value.repository}</dd>
              <dt className="font-medium">{t("posture.trace.commit")}</dt>
              <dd>
                <CredentialChip value={value.commit} label={t("posture.trace.commit")} fullValue />
              </dd>
              <dt className="font-medium">{t("posture.trace.image")}</dt>
              <dd>
                <CredentialChip value={value.image_digest} label={t("posture.trace.image")} fullValue />
              </dd>
            </dl>
            <div>
              <h5 className="font-medium">{t("posture.trace.processes")}</h5>
              <ul className="divide-y divide-border">
                {value.targets.map(({ identity_id, target_id, instance, state }) => (
                  <li key={JSON.stringify([identity_id, target_id])} className="grid min-w-0 gap-1 py-2">
                    <span>
                      {identity_id} · {target_id}
                    </span>
                    <p>{t(explanation(state))}</p>
                    {instance && (
                      <>
                        <span>
                          {instance.process} · {instance.address}
                        </span>
                        <span className="text-caption text-muted-foreground">
                          {t("posture.trace.processRead", { time: formatDateTime(instance.observed_at) })}
                        </span>
                        <span>{t("posture.trace.observed")}</span>
                        <CredentialChip value={instance.image_digest} label={t("posture.trace.observed")} fullValue />
                      </>
                    )}
                  </li>
                ))}
              </ul>
            </div>
            {value.skipped?.length ? (
              <div>
                <h5 className="font-medium">{t("posture.trace.omissions")}</h5>
                <ul>
                  {value.skipped.map(({ file, reason }) => (
                    <li key={file}>
                      {file} · {t(explanation(reason))}
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            {value.declared_only?.length ? (
              <div>
                <h5 className="font-medium">{t("posture.trace.declared")}</h5>
                <ul>
                  {value.declared_only.map((item, i) => (
                    <li key={i}>{[item.library, item.version, item.file].filter(Boolean).join(" · ")}</li>
                  ))}
                </ul>
              </div>
            ) : null}
            <div>
              <h5 className="font-medium">{t("posture.trace.calls", { count: value.examined })}</h5>
              <ul className="divide-y divide-border">
                {value.calls.map((call, i) => (
                  <li key={i} className="grid min-w-0 gap-1 py-2">
                    <span>
                      {call.file}:{call.line} · {call.language}
                    </span>
                    {call.generated && <span>{t("posture.trace.generated")}</span>}
                    <span>{[call.symbol, call.algorithm, call.library, call.version].filter(Boolean).join(" · ")}</span>
                    <span>{t(explanation(call.state))}</span>
                    <CredentialChip value={call.digest} label={t("posture.trace.file")} fullValue />
                  </li>
                ))}
              </ul>
            </div>
          </div>
        )}
      </details>
    </>
  );
}
