import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MCPFinding, MCPToolCall } from "@/lib/api-types.gen";
import { endpointIssuers, sourceLabel } from "@/lib/endpointIssuers";
import { inventoryFields, validatePublicInventory } from "@/lib/publicInventoryImport";

type Translate = ReturnType<typeof useTranslation>["t"];
const emptyAssignment = { row: "", target: "", profile: "" };
export const initialTransfer = {
  id: "",
  outcome: "",
  watch: "",
  name: "",
  source: "file",
  inventory: "",
  mapping: "",
  run: "",
  order: "",
  owner: "",
  fingerprint: "",
  leaf: "",
  issuerSource: "",
  issuerID: "",
  assignments: [emptyAssignment],
};
type Inputs = typeof initialTransfer;
const outcomes = ["mapped", "mapped_with_gaps", "duplicate", "unparseable", "expired", "withheld"] as const;
const observations = ["matched", "serves_other", "unreachable", "no_endpoint", "serves_trstctl", "renewed_by_other_product"] as const;
const canonicalID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const id = (s: string) => s.trim().toLowerCase();
const order = (s: string) => /^[1-9][0-9]{0,18}$/.test(s) && (s.length < 19 || s <= "9223372036854775807");
const issuerSources = ["platform", "private", "external"] as const;

function mappedColumns(content: string) {
  const pairs = new Map<string, string>();
  for (const line of content.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const split = line.lastIndexOf("=");
    const from = line.substring(0, split).trim(),
      to = line.substring(split + 1).trim();
    if (!from || pairs.has(from) || !inventoryFields.some((f) => f === to) || Array.from(pairs.values()).includes(to)) return null;
    pairs.set(from, to);
  }
  return Object.fromEntries(pairs);
}

function exportIssue(f: Inputs, t: Translate) {
  if (f.source === "file" && !mappedColumns(f.mapping)) return t("assistant.transfer.mappingError");
  const content = f.source === "file" ? f.inventory : f.leaf;
  if (!content.trim()) return "";
  try {
    validatePublicInventory(content, t);
  } catch (error) {
    return error instanceof Error ? error.message : t("certImport.invalidJSON");
  }
  if (f.source === "order" && !/^-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----$/.test(content.trim()))
    return t("assistant.transfer.leafError");
  return "";
}

export function safeRowContinuation(after: string, previous: string) {
  return /^[1-9][0-9]{0,9}$/.test(after) && Number(after) <= 2147483647 && Number(after) > Number(previous);
}

// Neither preview accepts an apply digest. The operator reviews the same
// inventory or transfer in Certificates before any change is possible.
export function transferArgs(tool: string, f: Inputs, t: Translate, after = ""): MCPToolCall | null {
  if (tool === "rest_list_switching_imports") return { query: { limit: "100" } };
  const name = f.name.trim();
  if (tool === "rest_preview_switching_import" || tool === "rest_preview_switching_wave") {
    if (!name || new TextEncoder().encode(name).length > 200) return null;
  }
  if (tool === "rest_preview_switching_import") {
    if (exportIssue(f, t)) return null;
    if (f.source === "file") {
      const column_map = mappedColumns(f.mapping);
      return column_map && f.inventory.trim() ? { body: { name, export: f.inventory, column_map } } : null;
    }
    const account_order = { run_id: id(f.run), owner_id: id(f.owner), order_id: f.order.trim(), fingerprint: id(f.fingerprint).replace(/[:\s]/g, "") };
    if (
      f.source !== "order" ||
      !canonicalID.test(account_order.run_id) ||
      !canonicalID.test(account_order.owner_id) ||
      !order(account_order.order_id) ||
      !/^[0-9a-f]{64}$/.test(account_order.fingerprint)
    )
      return null;
    return { body: { name, account_order, ...(f.leaf.trim() ? { public_certificate: f.leaf } : {}) } };
  }
  const path_params = { id: id(f.id) };
  if (!canonicalID.test(path_params.id)) return null;
  switch (tool) {
    case "rest_get_switching_import":
    case "rest_get_switching_wave":
    case "rest_list_switching_waves":
      return { path_params };
    case "rest_list_switching_import_rows":
      if (after && !safeRowContinuation(after, "")) return null;
      if ((f.outcome && !outcomes.some((s) => s === f.outcome)) || (f.watch && !observations.some((s) => s === f.watch))) return null;
      return {
        path_params,
        query: { limit: "20", ...(after ? { after } : {}), ...(f.outcome ? { outcome: f.outcome } : {}), ...(f.watch ? { watch_status: f.watch } : {}) },
      };
    case "rest_preview_switching_wave": {
      const source = issuerSources.find((s) => s === f.issuerSource);
      const ca = source === "platform" ? endpointIssuers([], [])[0].id : f.issuerID.trim();
      if (!source || !ca || !f.assignments.length || f.assignments.length > 100) return null;
      const seen = new Set<number>();
      const assignments = [];
      for (const item of f.assignments) {
        const row_number = Number(item.row);
        if (!safeRowContinuation(item.row, "") || seen.has(row_number) || !item.target.trim()) return null;
        seen.add(row_number);
        assignments.push({ row_number, target_id: item.target.trim(), ...(item.profile.trim() ? { profile_name: item.profile.trim() } : {}) });
      }
      return { path_params, body: { name, assignments, issuer: { source, id: ca } } };
    }
    default:
      return null;
  }
}

export function TransferFields({ tool, fields: f, loading, onChange }: { tool: string; fields: Inputs; loading: boolean; onChange: (fields: Inputs) => void }) {
  const { t } = useTranslation();
  if (tool === "rest_list_switching_imports") return null;
  const update = (values: Partial<Inputs>) => onChange({ ...f, ...values });
  function input(key: "id" | "name" | "run" | "order" | "owner" | "fingerprint" | "issuerID", label: string, hint?: string) {
    return (
      <Field label={label} required description={hint}>
        {(control) => <Input {...control} autoComplete="off" disabled={loading} required value={f[key]} onChange={(e) => update({ [key]: e.target.value })} />}
      </Field>
    );
  }
  if (tool === "rest_preview_switching_import") {
    const issue = exportIssue(f, t);
    return (
      <>
        {input("name", t("assistant.transfer.importName"))}
        <Field label={t("assistant.transfer.source")}>
          {(control) => (
            <Select {...control} disabled={loading} value={f.source} onChange={(e) => onChange({ ...initialTransfer, name: f.name, source: e.target.value })}>
              <option value="file">{t("assistant.transfer.export")}</option>
              <option value="order">{t("assistant.transfer.accountOrder")}</option>
            </Select>
          )}
        </Field>
        {f.source === "file" ? (
          <>
            <Field label={t("assistant.transfer.inventory")} description={t("assistant.transfer.inventoryHelp")} required className="sm:col-span-2">
              {(control) => (
                <Textarea
                  {...control}
                  autoComplete="off"
                  spellCheck={false}
                  disabled={loading}
                  required
                  value={f.inventory}
                  onChange={(e) => update({ inventory: e.target.value })}
                />
              )}
            </Field>
            <Field label={t("assistant.transfer.mapping")} description={t("assistant.transfer.mappingHelp")} className="sm:col-span-2">
              {(control) => (
                <Textarea
                  {...control}
                  autoComplete="off"
                  spellCheck={false}
                  disabled={loading}
                  value={f.mapping}
                  onChange={(e) => update({ mapping: e.target.value })}
                />
              )}
            </Field>
            <details className="sm:col-span-2 text-body">
              <summary>{t("assistant.transfer.columns")}</summary>
              <p className="break-words">{inventoryFields.join(", ")}</p>
            </details>
          </>
        ) : (
          <>
            {input("run", t("assistant.transfer.run"), t("assistant.transfer.uuid"))}
            {input("order", t("assistant.transfer.orderNumber"))}
            {input("owner", t("assistant.transfer.owner"), t("assistant.transfer.uuid"))}
            {input("fingerprint", t("assistant.transfer.fingerprint"))}
            <Field label={t("assistant.transfer.leaf")} description={t("assistant.transfer.publicOnly")} className="sm:col-span-2">
              {(control) => (
                <Textarea
                  {...control}
                  autoComplete="off"
                  spellCheck={false}
                  disabled={loading}
                  value={f.leaf}
                  onChange={(e) => update({ leaf: e.target.value })}
                />
              )}
            </Field>
          </>
        )}
        {issue && (
          <p role="alert" className="sm:col-span-2 text-body text-risk-critical">
            {issue}
          </p>
        )}
      </>
    );
  }
  const identity = input(
    "id",
    t(tool === "rest_get_switching_wave" ? "assistant.transfer.wave_id" : "assistant.transfer.import_id"),
    t("assistant.transfer.uuid"),
  );
  if (tool === "rest_list_switching_import_rows")
    return (
      <>
        {identity}
        <Field label={t("assistant.transfer.outcome")}>
          {(control) => (
            <Select {...control} value={f.outcome} disabled={loading} onChange={(e) => update({ outcome: e.target.value })}>
              <option value="">{t("assistant.records.any")}</option>
              {outcomes.map((s) => (
                <option key={s} value={s}>
                  {t(`assistant.transfer.${s}`)}
                </option>
              ))}
            </Select>
          )}
        </Field>
        <Field label={t("assistant.transfer.watch_status")}>
          {(control) => (
            <Select {...control} value={f.watch} disabled={loading} onChange={(e) => update({ watch: e.target.value })}>
              <option value="">{t("assistant.records.any")}</option>
              {observations.map((s) => (
                <option key={s} value={s}>
                  {t(`assistant.transfer.${s}`)}
                </option>
              ))}
            </Select>
          )}
        </Field>
      </>
    );
  if (tool !== "rest_preview_switching_wave") return identity;
  const assignment = (idx: number, field: keyof typeof emptyAssignment, label: string) => (
    <Field label={label} required={field !== "profile"}>
      {(control) => (
        <Input
          {...control}
          value={f.assignments[idx][field]}
          disabled={loading}
          required={field !== "profile"}
          autoComplete="off"
          onChange={(e) => update({ assignments: f.assignments.map((a, i) => (i === idx ? { ...a, [field]: e.target.value } : a)) })}
        />
      )}
    </Field>
  );
  return (
    <>
      {identity}
      {input("name", t("assistant.transfer.waveName"))}
      <Field label={t("assistant.transfer.issuerSource")} required>
        {(control) => (
          <Select {...control} value={f.issuerSource} disabled={loading} required onChange={(e) => update({ issuerSource: e.target.value, issuerID: "" })}>
            <option value="">{t("assistant.transfer.chooseIssuer")}</option>
            {issuerSources.map((source) => (
              <option key={source} value={source}>
                {sourceLabel(source, t)}
              </option>
            ))}
          </Select>
        )}
      </Field>
      {f.issuerSource && f.issuerSource !== "platform" && input("issuerID", t("assistant.transfer.issuerID"))}
      {f.assignments.map((_, i) => (
        <fieldset key={i} className="sm:col-span-2 grid gap-2 sm:grid-cols-3">
          <legend>{t("assistant.transfer.assignment", { number: String(i + 1) })}</legend>
          {assignment(i, "row", t("assistant.transfer.row_number"))}
          {assignment(i, "target", t("assistant.transfer.target"))}
          {assignment(i, "profile", t("assistant.transfer.profile"))}
          {f.assignments.length > 1 && (
            <Button type="button" variant="secondary" disabled={loading} onClick={() => update({ assignments: f.assignments.filter((_, idx) => i !== idx) })}>
              {t("assistant.transfer.remove", { number: String(i + 1) })}
            </Button>
          )}
        </fieldset>
      ))}
      <Button
        type="button"
        variant="secondary"
        disabled={loading || f.assignments.length >= 100}
        onClick={() => update({ assignments: [...f.assignments, emptyAssignment] })}
      >
        {t("assistant.transfer.add")}
      </Button>
      {new Set(f.assignments.map((a) => a.row).filter(Boolean)).size < f.assignments.filter((a) => a.row).length && (
        <p role="alert">{t("assistant.transfer.duplicateRow")}</p>
      )}
    </>
  );
}

const readouts = [
  {
    kind: "switching_import",
    tools: ["rest_list_switching_imports", "rest_get_switching_import"],
    fields: ["import_id", "status", "rows_total", "rows_recorded", "rows_applied", ...outcomes, "created_at"],
  },
  {
    kind: "switching_import_preview",
    tools: ["rest_preview_switching_import"],
    fields: ["rows_total", ...outcomes, "new_owners", "already_known", "sample_truncated"],
  },
  {
    kind: "switching_import_row",
    tools: ["rest_list_switching_import_rows"],
    fields: ["import_id", "row_number", "outcome", "watch_status", "owner_assigned", "certificate_recorded", "gaps"],
  },
  {
    kind: "switching_wave",
    tools: ["rest_list_switching_waves", "rest_get_switching_wave"],
    fields: ["wave_id", "import_id", "status", "rows", "preparing", "can_resume", "renewals_paused", "deploys_withdrawn", "created_at"],
  },
  { kind: "switching_wave_preview", tools: ["rest_preview_switching_wave"], fields: ["import_id", "planned", "excluded", "approvals_required"] },
] as const;
const states = ["cut_over", "rolled_back", "recording", "completed"] as const;
export function TransferReadFields({ tool, finding }: { tool: string; finding: MCPFinding }) {
  const { t } = useTranslation();
  const projection = readouts.find((p) => p.kind === finding.kind && p.tools.some((name) => name === tool));
  const attrs = finding.attributes;
  if (!projection || !attrs) return null;
  return projection.fields.map((field) => {
    const value = attrs[field];
    let display = typeof value === "string" ? value : "";
    if (field === "deploys_withdrawn") {
      if (attrs.status !== "rolled_back") return null;
      if (!/^(0|[1-9][0-9]*)$/.test(display)) display = t("assistant.transfer.unknownWithdrawal");
    } else if (field === "watch_status" || field === "outcome" || field === "status") {
      const values = field === "watch_status" ? observations : field === "outcome" ? outcomes : states;
      const known = values.find((s) => s === value);
      display = known ? t(`assistant.transfer.${known}`) : t("assistant.transfer.unknown");
    } else if (!display) return null;
    else if (value === "true" || value === "false") display = t(value === "true" ? "assistant.records.positive" : "assistant.records.negative");
    return (
      <div className="min-w-0" key={field}>
        <dt className="text-caption text-muted-foreground">{t(`assistant.transfer.${field}`)}</dt>
        <dd className="break-all text-body">{display}</dd>
      </div>
    );
  });
}
