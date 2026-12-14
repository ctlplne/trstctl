import { rejectDuplicateImportJSONKeys } from "@/lib/importJSONKeys";
import { SourceRouteSummary } from "./SourceRouteSummary";
import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { Field } from "@/components/ui/field";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, ApiError, type Me } from "@/lib/api";
import type { SwitchingImport, SwitchingImportPreview, SwitchingImportRequest, SwitchingImportRowList } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";
import { isAccessDenied, newIdempotencyKey } from "@/lib/apiTransport";
import { hasPermission } from "@/lib/access";
import { liveRefetchInterval, useApiQuery, useQueryClient } from "@/lib/query";
import { ImportRenewalHandoff } from "./ImportRenewalHandoff";

const fields = [
  "certificate_pem",
  "fingerprint_sha256",
  "common_name",
  "sans",
  "serial",
  "issuer",
  "not_after",
  "folder",
  "application",
  "owner_email",
  "owner_name",
  "renewal_managed",
  "renewal_window_days",
  "inventory_only",
  "cutover_approval_required",
  "certificate_status",
  "source_policy",
  "source_ca_account",
  "source_deployment_target",
  "key_algorithm",
  "endpoints",
] as const;
const outcomes = ["mapped", "mapped_with_gaps", "duplicate", "unparseable", "expired", "withheld"] as const;
type ImportRow = SwitchingImportPreview["items"][number] | SwitchingImportRowList["items"][number];
type Review = { request: SwitchingImportRequest; preview: SwitchingImportPreview; key: string };
type AccountOrder = Pick<NonNullable<SwitchingImportRequest["account_order"]>, "run_id" | "order_id" | "fingerprint">;
type Scope = readonly [string, string, string];

export function CertificateImport({ user }: { user: Me | null | undefined }) {
  const { t } = useTranslation();
  const [params, setParams] = useSearchParams();
  const selected = params.get("import");
  if (!selected || !user?.tenant_id || !user.subject) return null;
  const scope: Scope = [user.tenant_id, user.subject, (user.permissions ?? []).join("|")];
  const order: AccountOrder | undefined =
    selected === "account"
      ? { run_id: params.get("run") ?? "", order_id: params.get("order") ?? "", fingerprint: params.get("order_fingerprint") ?? "" }
      : undefined;
  function select(id?: string) {
    setParams((current) => {
      const next = new URLSearchParams(current);
      for (const key of ["run", "order", "order_fingerprint"]) next.delete(key);
      if (id) next.set("import", id);
      else next.delete("import");
      return next;
    });
  }
  return (
    <Dialog
      open
      onClose={() => select()}
      titleId="inventory-import-title"
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      panelClassName="relative max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-panel border bg-card p-comfortable shadow-elevation2"
    >
      <div className="grid gap-4">
        <div className="flex items-center justify-between gap-4">
          <h2 id="inventory-import-title" className="text-xl font-semibold">
            {t("certImport.title")}
          </h2>
          <Button type="button" variant="ghost" onClick={() => select()}>
            {t("certImport.close")}
          </Button>
        </div>
        {hasPermission(user, "certs:read") ? (
          selected === "new" || order ? (
            <ImportStart order={order} key={JSON.stringify([...scope, selected, order])} user={user} scope={scope} select={select} />
          ) : (
            <ImportResult key={JSON.stringify([...scope, selected])} id={selected} scope={scope} user={user} />
          )
        ) : (
          <p role="alert">{t("certImport.denied")}</p>
        )}
      </div>
    </Dialog>
  );
}

function ImportStart({ user, scope, select, order }: { order?: AccountOrder; user: Me; scope: Scope; select: (id: string) => void }) {
  const { t } = useTranslation();
  const recent = useApiQuery(["certificate-imports", ...scope], ({ signal }) => api.listSwitchingImports(scope[0], signal), { retry: false });
  const client = useQueryClient();
  function applied(record: SwitchingImport) {
    client.setQueryData(["certificate-import", ...scope, record.id], record);
    void client.invalidateQueries({ queryKey: ["certificate-imports", ...scope] });
    select(record.id);
  }
  if (order && (!hasPermission(user, "discovery:read") || !hasPermission(user, "owners:read"))) return <p role="alert">{t("certImport.accountPermissions")}</p>;
  if (isAccessDenied(recent.errorValue)) return <p role="alert">{t("certImport.denied")}</p>;
  return (
    <>
      {hasPermission(user, "certs:write") ? <ImportForm order={order} user={user} applied={applied} /> : <p>{t("certImport.readOnly")}</p>}
      {recent.error && <p role="alert">{recent.error}</p>}
      {Boolean(recent.data?.items.length) && (
        <div>
          <h3 className="font-semibold">{t("certImport.history")}</h3>
          <ul>
            {recent.data?.items.map((item) => (
              <li key={item.id}>
                <Button type="button" variant="ghost" onClick={() => select(item.id)}>
                  {item.name}
                </Button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </>
  );
}

function ImportForm({ user, applied, order }: { order?: AccountOrder; user: Me; applied: (record: SwitchingImport) => void }) {
  const { t } = useTranslation();
  const owners = useApiQuery(
    ["account-order-owners", user.tenant_id, user.subject, (user.permissions ?? []).join("|")],
    ({ signal }) => api.owners({ headers: { "X-Tenant-ID": user.tenant_id }, signal }),
    { enabled: !!order, retry: false },
  );
  const schema = z.object({
    name: z
      .string()
      .trim()
      .min(1, t("certImport.nameError"))
      .refine((value) => new TextEncoder().encode(value).length <= 200, t("certImport.nameError")),
    owner: z
      .string()
      .optional()
      .refine((value) => !order || owners.data?.some((entry) => entry.id === value), t("certImport.chooseOwner")),
    file: z.custom<FileList>(
      (files) => {
        const file = (files as FileList | undefined)?.[0];
        return order ? !file || (file.size > 0 && file.size <= 1024 * 1024) : Boolean(file && file.size > 0 && file.size <= 20 * 1024 * 1024);
      },
      order ? t("certImport.accountLeafError") : t("certImport.fileError"),
    ),
  });
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<z.infer<typeof schema>>({
    resolver: zodResolver(schema),
    defaultValues: { name: order ? t("certImport.accountName", { order: order.order_id }) : "" },
  });
  const [headings, setHeadings] = useState<Record<string, string>>({});
  const [review, setReview] = useState<Review | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const pending = useRef<AbortController | null>(null);
  const active = useRef(false);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
      pending.current?.abort();
    };
  }, []);
  async function request(work: (signal: AbortSignal) => Promise<void>) {
    if (!active.current || pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError("");
    try {
      await work(controller.signal);
    } catch (err) {
      if (!controller.signal.aborted) {
        if (err instanceof ApiError && err.status === 409 && review) {
          setReview(null);
          setError(t("certImport.stale"));
        } else {
          setError(apiProblemMessage(err, t("certImport.error")));
        }
      }
    } finally {
      pending.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  async function previewFile({ file, name, owner }: z.infer<typeof schema>) {
    await request(async (signal) => {
      const mapped = Object.entries(headings)
        .filter(([, value]) => value.trim())
        .map(([field, source]) => [source.trim(), field]);
      const column_map = Object.fromEntries(mapped);
      if (Object.keys(column_map).length !== mapped.length) throw new Error(t("certImport.ambiguous"));
      const content = (await file?.[0]?.text()) ?? "";
      if (signal.aborted) return;
      if (/-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/i.test(content)) throw new Error(t("certImport.private"));
      if (content.trimStart().startsWith("{")) {
        let envelope: unknown;
        try {
          envelope = JSON.parse(content.trimStart());
        } catch {
          throw new Error(t("certImport.invalidJSON"));
        }
        rejectDuplicateImportJSONKeys(content.trimStart(), t("certImport.invalidJSON"), t("certImport.duplicateJSON"));
        if (envelope && typeof envelope === "object" && "results" in envelope && Array.isArray(envelope.results)) {
          for (const record of envelope.results as unknown[]) {
            if (!record || typeof record !== "object") continue;
            const fields = record as Record<string, unknown>;
            if (["key", "key_passphrase", "enckey_base64"].some((key) => fields[key] != null && fields[key] !== "")) {
              throw new Error(t("certImport.private"));
            }
            const params = fields.dynamic_params;
            if (params != null && !(Array.isArray(params) && params.length === 0)) {
              throw new Error(t("certImport.managementParams"));
            }
          }
        }
      }
      const input: SwitchingImportRequest = order
        ? { name, account_order: { ...order, owner_id: owner! }, ...(content ? { public_certificate: content } : {}) }
        : { name, export: content, column_map };
      const report = await api.previewSwitchingImport(input, user.tenant_id, signal);
      if (!signal.aborted) setReview({ request: { ...input, preview_digest: report.digest }, preview: report, key: newIdempotencyKey() });
    });
  }
  const newOwners = review?.preview.owners.filter((owner) => owner.create).length ?? 0;
  const ownerDenied = newOwners > 0 && !hasPermission(user, "owners:write");
  return (
    <>
      <form hidden={Boolean(review)} onSubmit={(event) => void handleSubmit(previewFile)(event)}>
        <fieldset disabled={busy} className="grid gap-4">
          {order ? (
            <>
              <p>
                {t("certImport.accountSource", { order: order.order_id })} <code className="break-all">{order.fingerprint}</code>
              </p>
              <Field label={t("certHandoff.owner")} required error={errors.owner?.message}>
                {(control) => (
                  <Select {...control} {...register("owner")}>
                    <option value="">{t("certImport.chooseOwner")}</option>
                    {owners.data?.map((entry) => (
                      <option key={entry.id} value={entry.id}>
                        {entry.name} · {entry.id}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
              {owners.error && (
                <p role="alert">
                  {owners.error}{" "}
                  <Button type="button" onClick={owners.refetch}>
                    {t("certImport.retry")}
                  </Button>
                </p>
              )}
            </>
          ) : (
            <p>{t("certImport.intro")}</p>
          )}
          <Field label={t(order ? "certImport.accountLeaf" : "certImport.file")} required={!order} error={errors.file?.message}>
            {(control) => <Input {...control} {...register("file")} type="file" accept={order ? ".pem,.crt,.cer" : ".csv,.json,text/csv,application/json"} />}
          </Field>
          <Field label={t("certImport.name")} required error={errors.name?.message}>
            {(control) => <Input {...control} {...register("name")} />}
          </Field>
          {!order && (
            <details>
              <summary>{t("certImport.map")}</summary>
              <p className="my-2">{t("certImport.mapHelp")}</p>
              <div className="grid gap-3 sm:grid-cols-2">
                {fields.map((field) => (
                  <Field key={field} label={t(`certImport.fields.${field}`)}>
                    {(control) => <Input {...control} value={headings[field] ?? ""} onChange={(e) => setHeadings({ ...headings, [field]: e.target.value })} />}
                  </Field>
                ))}
              </div>
            </details>
          )}
          <Button type="submit">{t("certImport.preview")}</Button>
        </fieldset>
      </form>
      {error && <p role="alert">{error}</p>}
      {review && (
        <div className="grid gap-3">
          <h3 className="font-semibold">{t("certImport.review")}</h3>
          {order && (
            <p>
              {t("certImport.accountReview", {
                order: order.order_id,
                owner: owners.data?.find((entry) => entry.id === review.request.account_order?.owner_id)?.name ?? review.request.account_order?.owner_id ?? "",
              })}
            </p>
          )}
          <p>{t("certImport.reviewCounts", { rows: review.preview.rows, known: review.preview.known, owners: newOwners })}</p>
          <dl className="grid grid-cols-2 gap-1">
            {outcomes.map((outcome) => (
              <div key={outcome}>
                <dt>{t(`certImport.outcome.${outcome}`)}</dt>
                <dd>{typeof review.preview.counts[outcome] === "number" ? review.preview.counts[outcome] : 0}</dd>
              </div>
            ))}
          </dl>
          {review.preview.owners
            .filter((owner) => owner.create)
            .map((owner) => (
              <div key={JSON.stringify([owner.email, owner.application])}>{owner.email}</div>
            ))}
          <Rows items={review.preview.items} />
          {review.preview.items_truncated && <p>{t("certImport.truncated")}</p>}
          {ownerDenied && <p>{t("certImport.ownerDenied")}</p>}
          <div className="flex gap-3">
            <Button
              type="button"
              disabled={busy || ownerDenied}
              onClick={() =>
                void request(async (signal) => {
                  const record = await api.applySwitchingImport(review.request, review.key, user.tenant_id, signal);
                  if (!signal.aborted) applied(record);
                })
              }
            >
              {t("certImport.apply")}
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={busy}
              onClick={() => {
                setReview(null);
                setError("");
              }}
            >
              {t("certImport.edit")}
            </Button>
          </div>
        </div>
      )}
    </>
  );
}

function Rows({ items }: { items: ImportRow[] }) {
  const { t } = useTranslation();
  return (
    <ul className="divide-y">
      {items.map((item) => {
        const number = "row" in item ? item.row : item.row_number;
        return (
          <li key={number} className="grid gap-1 py-2">
            <span className="font-medium">
              {t("certImport.row", { row: number })} · {t(`certImport.outcome.${item.outcome}`)}
            </span>
            {item.common_name && <span>{item.common_name}</span>}
            {item.fingerprint_sha256 && <code className="break-all">{item.fingerprint_sha256}</code>}
            {item.owner_email && <span>{item.owner_email}</span>}
            <SourceRouteSummary route={item.source_route} expired={item.outcome === "expired"} />
            {item.cutover_approval_required != null && (
              <span>{t(item.cutover_approval_required ? "certImport.sourceApprovalRequired" : "certImport.sourceApprovalOptional")}</span>
            )}
            {item.reason && <span>{item.reason}</span>}
            {"unmapped_count" in item && !!item.unmapped_count && (
              <span>
                {t("certImport.unmappedColumns", { count: item.unmapped_count })} {item.unmapped_columns?.join(", ")}
              </span>
            )}
            {item.duplicate_of && <span>{t("certImport.dup", { row: item.duplicate_of })}</span>}
            {"known_certificate_id" in item && item.known_certificate_id && <span>{t("certImport.already")}</span>}
            {item.gaps?.length ? <span>{item.gaps.join(", ")}</span> : null}
          </li>
        );
      })}
    </ul>
  );
}

function ImportResult({ id, scope, user }: { id: string; scope: Scope; user: Me }) {
  const { t } = useTranslation();
  const client = useQueryClient();
  const [cursors, setCursors] = useState([""]);
  const after = cursors[cursors.length - 1]!;
  const record = useQuery({
    queryKey: ["certificate-import", ...scope, id],
    queryFn: ({ signal }) => api.getSwitchingImport(id, scope[0], signal),
    retry: false,
    refetchInterval: (query) => (!isAccessDenied(query.state.error) && query.state.data?.status === "recording" ? liveRefetchInterval(2500) : false),
  });
  const complete = !record.error && record.data?.status === "completed";
  const rows = useApiQuery(["certificate-import-rows", ...scope, id, after], ({ signal }) => api.switchingImportRows(id, after, scope[0], signal), {
    enabled: complete,
    retry: false,
  });
  const [tenant, subject, permissions] = scope;
  useEffect(() => {
    if (complete) void client.invalidateQueries({ queryKey: ["certificate-inventory", tenant, subject, permissions] });
  }, [complete, client, tenant, subject, permissions]);
  if (record.error)
    return (
      <div role="alert">
        {apiProblemMessage(record.error, t("certImport.error"))}{" "}
        <Button type="button" onClick={() => void record.refetch()}>
          {t("certImport.retry")}
        </Button>
      </div>
    );
  if (!record.data) return <p role="status">{t("certImport.loading")}</p>;
  const result = record.data;
  return (
    <div className="grid gap-3">
      <h3 className="font-semibold">{t(complete ? "certImport.finished" : "certImport.recording")}</h3>
      <p>{result.name}</p>
      {result.account_order && (
        <p>
          {t("certImport.accountSource", { order: result.account_order.order_id })} <code className="break-all">{result.account_order.fingerprint}</code>
        </p>
      )}
      <p role="status">{t("certImport.progress", { total: result.rows_total, applied: result.rows_applied, recorded: result.rows_recorded })}</p>
      <p>{t("certImport.watchOnly")}</p>
      {complete && (
        <>
          <h4>{t("certImport.rows")}</h4>
          {rows.error && (
            <div role="alert">
              {rows.error}{" "}
              <Button type="button" onClick={rows.refetch}>
                {t("certImport.retry")}
              </Button>
            </div>
          )}
          {rows.loading && <p role="status">{t("certImport.loading")}</p>}
          {rows.data && <Rows items={rows.data.items} />}
          <div className="flex gap-3">
            {cursors.length > 1 && (
              <Button type="button" onClick={() => setCursors(cursors.slice(0, -1))}>
                {t("certImport.prev")}
              </Button>
            )}
            {rows.data?.next_after && (
              <Button type="button" onClick={() => setCursors([...cursors, rows.data!.next_after])}>
                {t("certImport.next")}
              </Button>
            )}
          </div>
          <ImportRenewalHandoff importID={id} user={user} scope={scope} rows={rows.data?.items ?? []} />
        </>
      )}
    </div>
  );
}
