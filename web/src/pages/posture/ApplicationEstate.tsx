import { receivedText } from "@/lib/receivedText";
import { useId, useState } from "react";
import { Link } from "react-router-dom";
import { CycloneDXVersionField, type CycloneDXVersion } from "@/components/CycloneDXVersionField";
import { matchesCycloneDXVersion } from "@/lib/cyclonedxVersion";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import {
  api,
  type ApplicationEstate,
  type ApplicationEstateIdentity,
  type ApplicationCatalogComparison,
  type ApplicationCatalogReview,
  type CBOMCycloneDXExport,
} from "@/lib/api";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { TicketSync } from "./TicketSync";
import { ServiceChange, changeReasons } from "./ServiceChange";
import { CatalogReview } from "./CatalogReview";
import { ServiceAssets, assetReasons } from "./ServiceAssets";
import { ServicePilot, pilotReasons } from "./ServicePilot";
import { ServiceClients, clientReasons } from "./ServiceClients";
import { ServiceTrace, traceReasons } from "./ServiceTrace";
import { filesForService, traceFiles, type TraceFiles } from "./traceFiles";

const reasons = {
  ...pilotReasons,
  ...clientReasons,
  ...traceReasons,
  ...changeReasons,
  ...assetReasons,
  catalog_stale: "posture.estate.catalog_stale",
  catalog_incomplete: "posture.estate.catalog_incomplete",
  missing_identity: "posture.estate.missing_identity",
  unexpected_identity: "posture.estate.unexpected_identity",
  identity_inactive: "posture.estate.identity_inactive",
  owner_unknown: "posture.estate.owner_unknown",
  owner_changed: "posture.estate.owner_changed",
  scope_changed: "posture.estate.scope_changed",
  review_unconfirmed: "posture.estate.review_unconfirmed",
  stale_export: "posture.estate.stale_export",
  targets_unknown: "posture.estate.targets_unknown",
  different_direction: "posture.estate.different_direction",
  no_active_certificate: "posture.estate.no_active_certificate",
  predecessor_unconfirmed: "posture.estate.predecessor_unconfirmed",
  certificate_unconfirmed: "posture.estate.certificate_unconfirmed",
  certificate_expired: "posture.estate.certificate_expired",
  delivery_unconfirmed: "posture.estate.delivery_unconfirmed",
  identities_unknown: "posture.estate.identities_unknown",
  duplicate_target: "posture.estate.duplicate_target",
  missing_target: "posture.estate.missing_target",
  unexpected_target: "posture.estate.unexpected_target",
  review_incomplete: "posture.estate.review_incomplete",
  verified: "identities.backends.success",
  previous: "identities.backends.previous",
  missing: "identities.backends.waiting",
  stale: "identities.backends.stale",
  unreachable: "identities.backends.unreachable",
  different: "identities.backends.different",
  unconfirmed: "identities.backends.proof",
  superseded: "identities.backends.superseded",
  address_changed: "identities.backends.wrongAddress",
  revision_changed: "identities.backends.changed",
  invalid: "identities.backends.invalid",
  conflict: "identities.backends.conflict",
} as const;

function reasonLabel(key: string) {
  return Object.prototype.hasOwnProperty.call(reasons, key) ? reasons[key as keyof typeof reasons] : "posture.estate.failure";
}

function stateLabel(state: string) {
  if (state === "verified") return "posture.estate.replaced";
  if (state === "rolled_back") return "posture.estate.recovered";
  return state === "open" ? "posture.estate.open" : "posture.estate.unverified";
}

function download(result: ApplicationEstate | CBOMCycloneDXExport) {
  const url = URL.createObjectURL(new Blob([receivedText(result)], { type: "application/json" }));
  try {
    const a = document.createElement("a");
    a.href = url;
    a.download = "signed_bom" in result ? "trstctl-application-signed.json" : "trstctl-application-comparison.json";
    a.click();
  } finally {
    URL.revokeObjectURL(url);
  }
}

// Match the returned snapshot to the selected review. The offline verifier
// checks the signatures using an audit key the operator already trusts.
function reportSummary(doc: CBOMCycloneDXExport, data: ApplicationEstate, review: ApplicationCatalogReview, version: CycloneDXVersion) {
  const metadata = doc.bom.metadata as { properties?: Array<{ name: string; value: string }> } | undefined;
  const signature = doc.bom.signature as { value?: string } | undefined;
  const apps = metadata?.properties?.filter((p) => p.name === "trstctl:application:application_id");
  const proofs = metadata?.properties?.filter((p) => p.name === "trstctl:application:coverage:v1");
  if (
    !matchesCycloneDXVersion(doc, version) ||
    !doc.signed_bom ||
    !signature?.value ||
    apps?.length !== 1 ||
    apps[0].value !== data.application_id ||
    proofs?.length !== 1
  )
    throw new Error();
  const proof = JSON.parse(proofs[0].value) as {
    version: number;
    as_of: string;
    active_review_id: string;
    selected: { review: ApplicationCatalogReview; catalog: { application_id: string; tenant_id: string } };
    comparison: ApplicationCatalogComparison;
  };
  const { catalog, review: signed } = proof.selected;
  const { expected_services: total, covered_services: count } = proof.comparison;
  if (
    proof.version !== 1 ||
    !Number.isFinite(Date.parse(proof.as_of)) ||
    !proof.active_review_id ||
    !data.tenant_id ||
    catalog.tenant_id !== data.tenant_id ||
    catalog.application_id !== data.application_id ||
    proof.comparison.application_id !== data.application_id ||
    proof.comparison.tenant_id !== data.tenant_id ||
    signed.review_id !== review.review_id ||
    !review.catalog_sha256 ||
    signed.catalog_sha256 !== review.catalog_sha256 ||
    !Number.isSafeInteger(count) ||
    count < 0 ||
    (total != null && (typeof total !== "number" || !Number.isSafeInteger(total) || count > total))
  )
    throw new Error();
  return { asOf: proof.as_of, historical: proof.active_review_id !== review.review_id, comparison: proof.comparison };
}

function SignedCoverage({ data, review }: { data: ApplicationEstate; review: ApplicationCatalogReview }) {
  const { t, formatDateTime } = useTranslation();
  const id = useId();
  const [version, setVersion] = useState<CycloneDXVersion>("1.6");
  const [asked, setAsked] = useState(false);
  const report = useApiQuery(
    ["application-coverage-export", id, data.tenant_id, data.application_id, review.review_id, version],
    async ({ signal }) => {
      const doc =
        version === "1.6"
          ? await api.exportApplicationCoverage(data.application_id, review.review_id, signal)
          : await api.exportApplicationCoverage(data.application_id, review.review_id, signal, version);
      return { doc, ...reportSummary(doc, data, review, version) };
    },
    { enabled: asked, gcTime: 0, retry: false },
  );
  const failed = asked && report.error !== null;
  const ready = !asked || failed || report.fetching ? undefined : report.data;
  return (
    <div className="grid gap-2 border-t border-border pt-3">
      <p className="max-w-3xl text-caption text-muted-foreground">{t("posture.estate.proofGuide")}</p>
      <CycloneDXVersionField
        value={version}
        disabled={report.fetching}
        onChange={(next) => {
          setVersion(next);
          setAsked(false);
        }}
      />
      {report.fetching ? (
        <p role="status">{t("posture.estate.waiting")}</p>
      ) : failed ? (
        <p role="alert">{t("posture.estate.proofError")}</p>
      ) : (
        ready && (
          <div className="grid gap-1 wrap-anywhere" role="status">
            <p>{t("posture.estate.proofAt", { time: formatDateTime(ready.asOf), id: review.review_id })}</p>
            {ready.historical && <p className="font-semibold">{t("posture.estate.proofOlder")}</p>}
            <p>{t(stateLabel(ready.comparison.state))}</p>
            <ServiceCount value={ready.comparison} />
          </div>
        )
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="button" size="sm" variant="outline" disabled={report.fetching} onClick={asked ? report.refetch : () => setAsked(true)}>
          {t(asked ? "posture.estate.refreshProof" : "posture.estate.prepareProof")}
        </Button>
        {ready && (
          <Button type="button" size="sm" onClick={() => download(ready.doc)}>
            {t("posture.estate.downloadProof")}
          </Button>
        )}
      </div>
    </div>
  );
}

function ServiceCount({ value }: { value: ApplicationCatalogComparison }) {
  const { t } = useTranslation();
  const total = value.expected_services;
  const counts = { count: value.covered_services, total: typeof total === "number" ? total : 0 };
  return (
    <p>
      {typeof total === "number"
        ? t(value.state === "rolled_back" ? "posture.estate.restored" : "posture.estate.verified", counts)
        : t("posture.estate.unknown")}
    </p>
  );
}

function Coverage({
  value,
  records,
  reviewID,
  application,
  open,
}: {
  value: ApplicationCatalogComparison;
  records: Record<string, TraceFiles>;
  reviewID?: string;
  application: string;
  open: (app: string, reviewID?: string) => void;
}) {
  const { t } = useTranslation();
  return (
    <div className="grid gap-3">
      <div className="rounded-control bg-muted p-3">
        <p className="font-semibold">{t(stateLabel(value.state))}</p>
        <ServiceCount value={value} />
        <p>{t("posture.assets.coverage", { count: value.services.filter((s) => s.asset_checks?.length).length, total: value.services.length })}</p>
        <p>{t("posture.trace.summary", { count: value.services.filter((service) => service.trace).length, total: value.services.length })}</p>
        <p className="break-all text-caption text-muted-foreground">{t("posture.estate.revision", { source: value.source, revision: value.revision })}</p>
      </div>
      {value.gaps.length > 0 && (
        <div>
          <h4 className="font-semibold">{t("posture.estate.gapTitle")}</h4>
          <ul className="max-h-72 divide-y divide-border overflow-auto">
            {value.gaps.map((g, index) => (
              <li key={index} className="grid gap-1 py-2 wrap-anywhere">
                {g.service && (
                  <span className="font-medium">
                    {g.service} · {g.environment}
                  </span>
                )}
                <span>{t(reasonLabel(g.reason))}</span>
                {g.dependency && (
                  <span className="text-caption">
                    {g.dependency.service} · {g.dependency.environment}
                  </span>
                )}
                {g.client && <span className="font-medium">{g.client}</span>}
                {g.asset_id && <code className="text-caption">{[g.asset_id, g.source].filter(Boolean).join(" · ")}</code>}
                {g.identity_id && <code className="text-caption">{g.identity_id}</code>}
                {g.target_id && <code className="text-caption">{g.target_id}</code>}
              </li>
            ))}
          </ul>
        </div>
      )}
      <details>
        <summary className="cursor-pointer font-medium">{t("posture.estate.services")}</summary>
        <ul className="max-h-80 divide-y divide-border overflow-auto">
          {value.services.map((s, i) => (
            <li key={i} className="grid gap-1 py-2 wrap-anywhere">
              <span className="font-medium">
                {s.service} · {s.environment}
              </span>
              <span>
                {t(stateLabel(s.state))} · {t("posture.estate.progress", { count: s.verified_targets, total: s.expected_targets })}
              </span>
              {s.business_impact && <span>{s.business_impact}</span>}
              <ServiceChange service={s} />
              {reviewID && s.change && typeof value.expected_services === "number" && (
                <TicketSync
                  key={JSON.stringify([application, reviewID, s.change.case_id, s.change.scope_digest, s.change.action])}
                  app={application}
                  reviewID={reviewID}
                  change={s.change}
                  owner={s.owner_id}
                  open={open}
                />
              )}
              <ServicePilot checks={s.pilot_checks ?? []} />
              <ServiceClients checks={s.client_checks ?? []} />
              <ServiceAssets checks={s.asset_checks ?? []} />
              {s.trace ? (
                <ServiceTrace value={s.trace} files={filesForService(records, s)} />
              ) : (
                <p className="text-caption text-muted-foreground">{t("posture.trace.absent")}</p>
              )}
            </li>
          ))}
        </ul>
      </details>
    </div>
  );
}

function CertificateEvidence({ item }: { item: ApplicationEstateIdentity }) {
  const { t, formatDateTime } = useTranslation();
  const current = item.current;
  const check = item.backend_verification;
  return (
    <li className="grid gap-2 py-3 wrap-anywhere">
      <Link className="font-semibold text-primary underline" to={"/identities?identity=" + encodeURIComponent(item.identity_id)}>
        {item.name}
      </Link>
      <p>
        {t("posture.estate.linked", {
          service: item.owner.service || t("posture.estate.noService"),
          environment: item.owner.environment || t("posture.estate.noEnvironment"),
          owner: item.owner_name,
        })}
      </p>
      {current ? (
        <div className="grid gap-1">
          {current.evidence !== "verified_leaf" && <span>{t("posture.estate.unknownLeaf")}</span>}
          {current.issuer && <span>{t("posture.estate.issuer", { name: current.issuer })}</span>}
          {current.algorithm && current.not_after && (
            <span>{t("posture.estate.issued", { algorithm: current.algorithm, date: formatDateTime(current.not_after) })}</span>
          )}
          {current.assessment?.out_of_policy && <span className="font-medium">{t("posture.estate.bad")}</span>}
          {current.assessment?.quantum_vulnerable && <span>{t("posture.estate.pqc")}</span>}
          <span>{t("posture.estate.current")}</span>
          <code className="break-all text-caption">{current.fingerprint}</code>
          {item.predecessor && (
            <>
              <span>{t("posture.estate.before")}</span>
              <code className="break-all text-caption">{item.predecessor.fingerprint}</code>
            </>
          )}
        </div>
      ) : (
        <p>{t("posture.estate.waitingForLeaf")}</p>
      )}
      {check ? (
        <details>
          <summary className="cursor-pointer font-medium">
            {t("posture.estate.progress", { count: check.verified, total: check.expected })} · {t(stateLabel(check.state))}
          </summary>
          {check.fingerprint && (
            <p className="py-1">
              {t("posture.estate.expected")} <code className="break-all text-caption">{check.fingerprint}</code>
            </p>
          )}
          <ul className="divide-y divide-border">
            {check.backends.map((b) => (
              <li key={b.target_id} className="grid gap-1 py-2">
                <span className="font-medium">{b.name || b.target_id}</span>
                <span>{b.address}</span>
                <span>{t(reasonLabel(b.state))}</span>
                {b.checked_at && <span>{t("posture.estate.reading", { time: formatDateTime(b.checked_at) })}</span>}
                {b.observed_fingerprint && (
                  <>
                    <span>{t("posture.estate.observed")}</span>
                    <code className="break-all text-caption">{b.observed_fingerprint}</code>
                  </>
                )}
              </li>
            ))}
          </ul>
        </details>
      ) : (
        <p>{t("posture.estate.unknownMembers")}</p>
      )}
    </li>
  );
}

type Selection = {
  id: string;
  file?: File;
  version: number;
  reviewID?: string;
};
function Evidence({ selection, open }: { selection: Selection; open: (app: string, reviewID?: string) => void }) {
  const { t, formatDateTime } = useTranslation();
  const key = useId();
  const client = useQueryClient();
  const saved = selection.reviewID ? client.getQueryData<ApplicationCatalogReview>(["application-review", selection.id, selection.reviewID]) : undefined;
  const result = useApiQuery<{ estate: ApplicationEstate; records: Record<string, TraceFiles> }>(
    ["application-estate", key, selection.version],
    async ({ signal }) => {
      if (!selection.file) {
        const result = selection.reviewID
          ? await api.getApplicationEstate(selection.id, signal, selection.reviewID)
          : await api.getApplicationEstate(selection.id, signal);
        if (result.application_id !== selection.id || (selection.reviewID && result.catalog_review?.review_id !== selection.reviewID)) throw new Error();
        if (saved && result.catalog_review?.catalog_sha256 !== saved.catalog_sha256) throw new Error();
        return { estate: result, records: traceFiles(result) };
      }
      const raw = await selection.file.text();
      const estate = await api.compareApplicationEstate(raw, signal);
      return { estate, records: traceFiles(estate, raw) };
    },
    { gcTime: 0, retry: false },
  );
  // A scope mismatch throws without a message. Even an empty message
  // must hide the previous result and all downloads for it.
  const data = result.error === null ? result.data?.estate : null;
  if (result.loading) return <p role="status">{t("posture.estate.waiting")}</p>;
  return (
    <div className="grid gap-3 border-t border-border pt-3">
      {!data || (selection.file && !data.comparison) ? (
        <p role="alert">{saved ? t("posture.reviews.savedUnavailable", { id: saved.review_id }) : t("posture.estate.failed")}</p>
      ) : (
        <>
          <p className="font-medium wrap-anywhere">{t("posture.estate.scope", { app: data.application_id, time: formatDateTime(data.as_of) })}</p>
          <CatalogReview data={data} file={selection.file} open={open} disabled={result.fetching} />
          {data.comparison ? (
            <Coverage
              value={data.comparison}
              records={result.data?.records ?? {}}
              application={data.application_id}
              open={open}
              reviewID={!selection.file && data.active_review_id === data.catalog_review?.review_id ? data.active_review_id : undefined}
            />
          ) : (
            <p>{t("posture.estate.unknown")}</p>
          )}
          <h4 className="font-semibold">{t("posture.estate.identities")}</h4>
          {data.identities.length === 0 ? (
            <p>{t("posture.estate.empty")}</p>
          ) : (
            <ul className="max-h-96 divide-y divide-border overflow-auto">
              {data.identities.map((item) => (
                <CertificateEvidence key={item.identity_id} item={item} />
              ))}
            </ul>
          )}
        </>
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="button" size="sm" variant="outline" disabled={result.fetching} onClick={result.refetch}>
          {t("posture.estate.refresh")}
        </Button>
        {data?.comparison && (
          <Button type="button" size="sm" variant="outline" disabled={result.fetching} onClick={() => download(data)}>
            {t("posture.estate.download")}
          </Button>
        )}
      </div>
      {!selection.file && !result.fetching && data?.catalog_review?.review_id && (
        <SignedCoverage key={data.catalog_review.review_id + "-" + data.as_of} data={data} review={data.catalog_review} />
      )}
    </div>
  );
}

export function ApplicationEstatePanel({ initialID = "" }: { initialID?: string }) {
  const { t } = useTranslation();
  const [id, setID] = useState(initialID);
  const [file, setFile] = useState<File>();
  const [selection, setSelection] = useState<Selection | null>(initialID ? { id: initialID, version: 0 } : null);
  const start = (file?: File) => setSelection((previous) => ({ file, id: id.trim(), version: (previous?.version ?? 0) + 1 }));
  return (
    <section className="grid gap-3 rounded-panel border border-border bg-card p-4 text-sm" aria-labelledby="estate-heading">
      <div>
        <h3 className="font-semibold" id="estate-heading">
          {t("posture.estate.title")}
        </h3>
        <p className="mt-1 max-w-3xl text-muted-foreground">{t("posture.estate.intro")}</p>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (id.trim()) start();
          }}
        >
          <Field label={t("posture.estate.id")} controlId="estate-app">
            {(control) => (
              <Input
                {...control}
                value={id}
                onChange={(e) => {
                  setID(e.target.value);
                  setSelection(null);
                }}
              />
            )}
          </Field>
          <Button size="sm" type="submit" disabled={!id.trim()}>
            {t("posture.estate.lookup")}
          </Button>
        </form>
        <div className="flex min-w-0 flex-wrap items-end gap-2">
          <Field label={t("posture.estate.file")} controlId="estate-file">
            {(control) => (
              <Input
                {...control}
                type="file"
                accept=".json,application/json"
                onChange={(e) => {
                  setFile(e.target.files?.[0]);
                  setSelection(null);
                }}
              />
            )}
          </Field>
          <Button type="button" size="sm" variant="outline" disabled={!file} onClick={() => start(file)}>
            {t("posture.estate.compare")}
          </Button>
        </div>
      </div>
      <p className="text-caption text-muted-foreground">
        {t("posture.estate.limits")}{" "}
        <a href="https://github.com/ctlplne/trstctl/blob/main/docs/features/lifecycle-and-pqc.md#application-coverage" className="text-primary underline">
          {t("posture.estate.guide")}
        </a>
      </p>
      {selection &&
        (selection.file && selection.file.size > 1048576 ? (
          <p role="alert">{t("posture.estate.size")}</p>
        ) : (
          <Evidence
            selection={selection}
            open={(app, reviewID) => {
              setSelection((current) => (current === selection ? { id: app, version: current.version + 1, reviewID } : current));
            }}
          />
        ))}
    </section>
  );
}
