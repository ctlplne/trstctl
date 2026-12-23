import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Plus } from "lucide-react";
import { CredentialChip } from "@/components/CredentialChip";
import { DataGrid, type DataGridColumn } from "@/components/DataGrid";
import { StatusBadge } from "@/components/StatusBadge";
import { useCan } from "@/components/rbac";
import { Num } from "@/components/typography";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import type { Observation, Observer } from "@/lib/api-types.gen";
import { listObservations, listObservers } from "@/lib/observersApi";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { gridReadState as gridState, readOutcome } from "@/lib/readOutcome";
import type { StatusTone } from "@/lib/statusVocab";
import { ObserverWizard } from "./ObserverWizard";

const observersKey = ["external-observers"] as const;

const verdictName: Record<Observation["verdict"], MessageKey> = {
  match: "integrate.observers.verdict.match",
  mismatch: "integrate.observers.verdict.mismatch",
  unreachable: "integrate.observers.verdict.unreachable",
  unexpected: "integrate.observers.verdict.unexpected",
};

const verdictMeaning: Record<Observation["verdict"], MessageKey> = {
  match: "integrate.observers.verdict.matchDetail",
  mismatch: "integrate.observers.verdict.mismatchDetail",
  unreachable: "integrate.observers.verdict.unreachableDetail",
  unexpected: "integrate.observers.verdict.unexpectedDetail",
};

const verdictTone: Record<Observation["verdict"], StatusTone> = {
  match: "success",
  mismatch: "critical",
  unreachable: "warning",
  unexpected: "neutral",
};

const healthWords: Record<Observation["health"], MessageKey> = {
  healthy: "integrate.observers.health.healthy",
  degraded: "integrate.observers.health.degraded",
  unhealthy: "integrate.observers.health.unhealthy",
  unknown: "integrate.observers.health.unknown",
};

/** External observers: the monitors outside trstctl that report what an
 * endpoint serves. Lives with the other connections to outside systems; it
 * registers them and reads back what they saw. */
export function ExternalObserversPanel() {
  const { t, formatDateTime } = useTranslation();
  const queryClient = useQueryClient();
  const canReadObservers = useCan("notifications:read");
  const canWrite = useCan("notifications:write");
  const canReadObservations = useCan("discovery:read");
  const [editing, setEditing] = useState<{ observer: Observer | null } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [observerFilter, setObserverFilter] = useState("");
  const [endpointInput, setEndpointInput] = useState("");
  const [endpointFilter, setEndpointFilter] = useState("");

  useEffect(() => {
    const timer = window.setTimeout(() => setEndpointFilter(endpointInput.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [endpointInput]);

  const observers = useApiQuery(observersKey, ({ signal }) => listObservers(signal), { enabled: canReadObservers, retry: false });
  const observations = useApiQuery(
    ["external-observations", observerFilter, endpointFilter],
    ({ signal }) => listObservations({ observerID: observerFilter || undefined, endpoint: endpointFilter || undefined }, signal),
    { enabled: canReadObservations, retry: false },
  );
  const observerRows = observers.data?.items ?? [];
  const observationRows = observations.data?.items ?? [];
  const observersRead = readOutcome(observers.errorValue, canReadObservers);
  const observationsRead = readOutcome(observations.errorValue, canReadObservations);
  const filtered = observerFilter !== "" || endpointFilter !== "";

  const observerColumns: Array<DataGridColumn<Observer>> = [
    { id: "name", header: t("integrate.observers.name"), cell: (observer) => <span className="font-medium">{observer.name}</span> },
    {
      id: "events",
      header: t("integrate.observers.events"),
      cell: (observer) =>
        observer.events_url ? <span className="break-all font-mono text-xs">{observer.events_url}</span> : t("integrate.observers.noEvents"),
    },
    {
      id: "secret",
      header: t("integrate.observers.secret"),
      cell: (observer) =>
        observer.credential_ref ? <span className="break-all font-mono text-xs">{observer.credential_ref}</span> : t("integrate.observers.unsigned"),
    },
    {
      id: "status",
      header: t("integrate.observers.status"),
      cell: (observer) => (
        <StatusBadge
          value={observer.enabled ? "enabled" : "disabled"}
          label={observer.enabled ? t("integrate.observers.enabled") : t("integrate.observers.disabled")}
          tone={observer.enabled ? "success" : "neutral"}
        />
      ),
    },
    {
      id: "actions",
      header: <span className="sr-only">{t("integrate.observers.actions")}</span>,
      cell: (observer) =>
        canWrite ? (
          <Button
            type="button"
            size="sm"
            variant="outline"
            aria-label={t("integrate.observers.changeNamed", { name: observer.name })}
            onClick={() => setEditing({ observer })}
          >
            {t("integrate.observers.change")}
          </Button>
        ) : null,
    },
  ];

  const observationColumns: Array<DataGridColumn<Observation>> = [
    { id: "time", header: t("integrate.observers.observedAt"), cell: (row) => <Num>{formatDateTime(row.observed_at)}</Num> },
    {
      id: "endpoint",
      header: t("integrate.observers.endpoint"),
      cell: (row) => (
        <span className="grid gap-0.5">
          <Num className="text-xs">{row.endpoint}</Num>
          <span className="text-2xs text-muted-foreground">
            {row.vantage ? t("integrate.observers.fromVantage", { observer: row.observer_name, vantage: row.vantage }) : row.observer_name}
          </span>
        </span>
      ),
    },
    {
      id: "verdict",
      header: t("integrate.observers.verdict"),
      cell: (row) => {
        return (
          <span className="grid gap-1">
            <StatusBadge value={row.verdict} label={t(verdictName[row.verdict])} tone={verdictTone[row.verdict]} />
            <span className="text-2xs text-muted-foreground">{t(verdictMeaning[row.verdict])}</span>
            <span className="text-2xs text-muted-foreground">{t(healthWords[row.health])}</span>
            {row.detail ? <span className="text-2xs text-muted-foreground">{row.detail}</span> : null}
          </span>
        );
      },
    },
    {
      id: "certificate",
      header: t("integrate.observers.certificate"),
      cell: (row) => (
        <span className="grid gap-1 text-xs">
          {row.expected_fingerprint ? (
            <>
              <CredentialChip value={row.expected_fingerprint} label={t("integrate.observers.expectedFingerprint")} />
              <Link className="font-medium text-brand-accent underline" to={`/certificates?fingerprint=${encodeURIComponent(row.expected_fingerprint)}`}>
                {row.verdict === "mismatch" ? t("integrate.observers.openExpected") : t("integrate.observers.openCertificate")}
              </Link>
            </>
          ) : null}
          {row.verdict === "mismatch" && row.served_fingerprint ? (
            <span className="grid gap-0.5">
              <span className="text-2xs text-muted-foreground">{t("integrate.observers.served")}</span>
              <CredentialChip value={row.served_fingerprint} label={t("integrate.observers.servedFingerprint")} />
            </span>
          ) : null}
        </span>
      ),
    },
  ];

  return (
    <div className="grid min-w-0 gap-6">
      <section aria-labelledby="observers-heading" className="grid gap-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="grid gap-1">
            <h2 id="observers-heading" className="text-title font-semibold">
              {t("integrate.observers.heading")}
            </h2>
            <p className="max-w-3xl text-sm text-muted-foreground">{t("integrate.observers.description")}</p>
          </div>
          {canWrite && !editing ? (
            <Button type="button" onClick={() => setEditing({ observer: null })}>
              <Plus className="h-4 w-4" aria-hidden="true" />
              {t("integrate.observers.add")}
            </Button>
          ) : null}
        </div>
        {!canWrite ? <p className="text-caption text-muted-foreground">{t("integrate.observers.writeDenied")}</p> : null}
        {notice ? (
          <p role="status" className="rounded-control border border-status-success/30 bg-status-success/10 p-3 text-sm">
            {notice}
          </p>
        ) : null}
        {editing ? (
          <ObserverWizard
            key={editing.observer?.id ?? "new"}
            observer={editing.observer}
            onCancel={() => setEditing(null)}
            onDone={(saved) => {
              setEditing(null);
              setNotice(t("integrate.observers.saved", { name: saved.name }));
              void queryClient.invalidateQueries({ queryKey: observersKey });
            }}
          />
        ) : (
          <DataGrid
            ariaLabel={t("integrate.observers.gridLabel")}
            rows={observerRows}
            columns={observerColumns}
            getRowId={(observer) => observer.id}
            virtualization={false}
            state={gridState(observersRead, observers.loading)}
            stateTitle={
              observersRead === "unavailable"
                ? t("integrate.observers.unavailable")
                : observersRead === "failed"
                  ? t("integrate.observers.loadFailed")
                  : t("integrate.observers.none")
            }
            stateMessage={
              observersRead === "denied"
                ? t("integrate.observers.readDeniedDetail")
                : observersRead === "unavailable"
                  ? t("integrate.observers.unavailableDetail")
                  : (observers.error ?? t("integrate.observers.noneDetail"))
            }
          />
        )}
      </section>

      <section aria-labelledby="observations-heading" className="grid gap-3">
        <div className="grid gap-1">
          <h2 id="observations-heading" className="text-title font-semibold">
            {t("integrate.observers.observationsHeading")}
          </h2>
          <p className="max-w-3xl text-sm text-muted-foreground">{t("integrate.observers.observationsDescription")}</p>
        </div>
        {canReadObservations ? (
          <div className="grid gap-3 md:grid-cols-2">
            {canReadObservers ? (
              <Field label={t("integrate.observers.filterObserver")}>
                {(control) => (
                  <Select {...control} value={observerFilter} onChange={(event) => setObserverFilter(event.target.value)}>
                    <option value="">{t("integrate.observers.allObservers")}</option>
                    {observerRows.map((observer) => (
                      <option key={observer.id} value={observer.id}>
                        {observer.name}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
            ) : null}
            <Field label={t("integrate.observers.filterEndpoint")} description={t("integrate.observers.filterEndpointHelp")}>
              {(control) => (
                <Input
                  {...control}
                  value={endpointInput}
                  autoComplete="off"
                  placeholder={t("integrate.observers.endpointExample")}
                  onChange={(event) => setEndpointInput(event.target.value)}
                />
              )}
            </Field>
          </div>
        ) : null}
        <DataGrid
          ariaLabel={t("integrate.observers.observationsLabel")}
          rows={observationRows}
          columns={observationColumns}
          getRowId={(row) => row.id}
          virtualization={false}
          state={gridState(observationsRead, observations.loading)}
          stateTitle={
            observationsRead === "unavailable"
              ? t("integrate.observers.observationsUnavailable")
              : observationsRead === "failed"
                ? t("integrate.observers.observationsFailed")
                : filtered
                  ? t("integrate.observers.observationsNoneFiltered")
                  : t("integrate.observers.observationsNone")
          }
          stateMessage={
            observationsRead === "denied"
              ? t("integrate.observers.observationsDeniedDetail")
              : observationsRead === "unavailable"
                ? t("integrate.observers.observationsUnavailableDetail")
                : (observations.error ?? (filtered ? t("integrate.observers.observationsNoneFilteredDetail") : t("integrate.observers.observationsNoneDetail")))
          }
        />
      </section>
    </div>
  );
}
