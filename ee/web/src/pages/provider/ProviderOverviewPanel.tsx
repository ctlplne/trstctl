// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { useEffect, useState } from "react";

import { DataGrid } from "@/components/DataGrid";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { formatDateTime } from "@/i18n/format";
import { translateNow } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";
import { ProviderAuthError, providerApi, type ProviderCustomerOverview } from "../../lib/providerApi";
import { useApiQuery } from "@/lib/query";

const states = ["attention", "healthy", "no_certificates", "not_shared", "unavailable", "leaving"] as const;

const stateLabels: Record<ProviderCustomerOverview["state"], MessageKey> = {
  attention: "provider.overview.state.attention",
  healthy: "provider.overview.state.healthy",
  no_certificates: "provider.overview.state.noCertificates",
  not_shared: "provider.overview.state.notShared",
  unavailable: "provider.overview.state.unavailable",
  leaving: "provider.overview.state.leaving",
};

type NumberColumn =
  | "certificates_ended"
  | "ending_7_days"
  | "ending_30_days"
  | "renewals_failed"
  | "renewals_waiting"
  | "revocation_lists_failed"
  | "agents_off"
  | "approvals_waiting";

const numberColumns: Array<{ id: NumberColumn; header: MessageKey }> = [
  { id: "certificates_ended", header: "provider.overview.col.ended" },
  { id: "ending_7_days", header: "provider.overview.col.ending7" },
  { id: "ending_30_days", header: "provider.overview.col.ending30" },
  { id: "renewals_failed", header: "provider.overview.col.failed" },
  { id: "renewals_waiting", header: "provider.overview.col.waiting" },
  { id: "revocation_lists_failed", header: "provider.overview.col.revocationLists" },
  { id: "agents_off", header: "provider.overview.col.agentsOff" },
  { id: "approvals_waiting", header: "provider.overview.col.approvals" },
];

/** Every customer that the operator may read, the worst first. */
export function ProviderOverviewPanel({ sessionId, onAuthError }: { sessionId: string; onAuthError: () => void }) {
  const [text, setText] = useState("");
  const [state, setState] = useState("");
  const [sort, setSort] = useState("worst");
  const [error, setError] = useState<string | null>(null);
  const read = useApiQuery(["provider", "overview", sessionId, text, state, sort], () => providerApi.overview({ q: text, state, sort }), {
    live: { intervalMs: 60_000 },
    retry: false,
  });
  useEffect(() => {
    if (read.errorValue instanceof ProviderAuthError) onAuthError();
  }, [read.errorValue, onAuthError]);
  const lines = read.data?.customers;
  // A refused sign-in is the console's to explain; its detail is not shown here.
  const failure = read.errorValue instanceof ProviderAuthError ? null : read.error;

  async function download() {
    setError(null);
    try {
      await providerApi.downloadOverview({ q: text, state, sort });
    } catch (reason) {
      if (reason instanceof ProviderAuthError) {
        onAuthError();
        return;
      }
      setError(reason instanceof Error ? reason.message : String(reason));
    }
  }

  return (
    <section className="mt-6" aria-label={translateNow("provider.overview.title")}>
      <h2 className="text-title font-semibold">{translateNow("provider.overview.title")}</h2>
      <div className="mt-2 flex flex-wrap items-end gap-2">
        <label className="text-caption">
          {translateNow("provider.overview.filter")}
          <Input className="ms-2 inline-block w-auto" value={text} onChange={(event) => setText(event.target.value)} />
        </label>
        <label className="text-caption">
          {translateNow("provider.overview.show")}
          <Select className="ms-2 inline-block w-auto" value={state} onChange={(event) => setState(event.target.value)}>
            <option value="">{translateNow("provider.overview.all")}</option>
            {states.map((value) => (
              <option key={value} value={value}>
                {translateNow(stateLabels[value])}
              </option>
            ))}
          </Select>
        </label>
        <label className="text-caption">
          {translateNow("provider.overview.sort")}
          <Select className="ms-2 inline-block w-auto" value={sort} onChange={(event) => setSort(event.target.value)}>
            <option value="worst">{translateNow("provider.overview.sort.worst")}</option>
            <option value="name">{translateNow("provider.overview.sort.name")}</option>
            <option value="contact">{translateNow("provider.overview.sort.contact")}</option>
          </Select>
        </label>
        <Button type="button" variant="outline" onClick={() => void download()}>
          {translateNow("provider.overview.export")}
        </Button>
      </div>
      {error ? <p className="mt-2 text-caption text-status-danger">{error}</p> : null}
      <DataGrid
        ariaLabel={translateNow("provider.overview.title")}
        className="mt-2"
        rows={lines ?? []}
        getRowId={(line) => line.tenant_id}
        state={failure ? "error" : !lines ? "loading" : lines.length === 0 ? "empty" : "ready"}
        stateMessage={failure || translateNow("provider.overview.none")}
        columns={[
          { id: "name", header: translateNow("source.provider.col.name.l3prov0013"), cell: (line) => line.name },
          {
            id: "state",
            header: translateNow("source.provider.col.status.l3prov0015"),
            cell: (line) =>
              line.waiting_step ? translateNow("provider.overview.waitingStep", { step: line.waiting_step }) : translateNow(stateLabels[line.state]),
          },
          ...numberColumns.map((column) => ({
            id: column.id,
            header: translateNow(column.header),
            cell: (line: ProviderCustomerOverview) => line.condition?.[column.id] ?? translateNow("provider.overview.unknown"),
          })),
          {
            id: "last_contact",
            header: translateNow("provider.overview.col.lastContact"),
            cell: (line) => (line.condition?.last_contact ? formatDateTime(line.condition.last_contact) : translateNow("provider.overview.unknown")),
          },
        ]}
      />
    </section>
  );
}
