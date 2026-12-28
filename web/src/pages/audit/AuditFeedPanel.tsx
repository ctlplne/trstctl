import { useMemo, useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm, useWatch } from "react-hook-form";
import { z } from "zod";
import { DataGrid, type DataGridColumn, type DataGridState } from "@/components/DataGrid";
import { StatusBadge } from "@/components/StatusBadge";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type AuditFeed, type AuditFeedPreview, type AuditFeedRequest } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useApiQuery, useQueryClient } from "@/lib/query";

type ValidationMessage =
  | "audit.feeds.validation.required"
  | "audit.feeds.validation.uuid"
  | "audit.feeds.validation.url"
  | "audit.feeds.validation.tokenRef"
  | "audit.feeds.validation.interval"
  | "audit.feeds.validation.batch"
  | "audit.feeds.validation.cidrs";

function buildSchema(t: (key: ValidationMessage) => string) {
  return z
    .object({
      id: z
        .string()
        .trim()
        .uuid(t("audit.feeds.validation.uuid"))
        .refine((value) => value !== "00000000-0000-0000-0000-000000000000", t("audit.feeds.validation.uuid")),
      name: z.string().trim().min(1, t("audit.feeds.validation.required")),
      provider: z.enum(["splunk-hec", "sentinel", "syslog", "elastic"]),
      endpointUrl: z.string().trim().url(t("audit.feeds.validation.url")),
      tokenRef: z
        .string()
        .trim()
        .regex(/^(env:[A-Z][A-Z0-9_]*)?$/, t("audit.feeds.validation.tokenRef")),
      intervalSeconds: z.number().int().min(60, t("audit.feeds.validation.interval")).max(86400, t("audit.feeds.validation.interval")),
      batchSize: z.number().int().min(1, t("audit.feeds.validation.batch")).max(500, t("audit.feeds.validation.batch")),
      enabled: z.boolean(),
      allowPrivateEndpoint: z.boolean(),
      privateEgressCidrs: z.string(),
      // P5-L4: how an Elasticsearch feed presents its credential.
      authScheme: z.enum(["api_key", "basic", "bearer"]),
      // P5-L2: the client certificate a syslog feed presents for mutual TLS.
      clientCertRef: z
        .string()
        .trim()
        .regex(/^(env:[A-Z][A-Z0-9_]*)?$/, t("audit.feeds.validation.tokenRef")),
    })
    .superRefine((values, context) => {
      // P5: a syslog receiver may be verified through the system roots, so its
      // CA reference is optional; every other collector needs a credential.
      if (values.provider !== "syslog" && values.tokenRef === "") {
        context.addIssue({ code: "custom", path: ["tokenRef"], message: t("audit.feeds.validation.tokenRef") });
      }
      if (values.allowPrivateEndpoint && lines(values.privateEgressCidrs).length === 0) {
        context.addIssue({ code: "custom", path: ["privateEgressCidrs"], message: t("audit.feeds.validation.cidrs") });
      }
    });
}

type FeedValues = z.infer<ReturnType<typeof buildSchema>>;

function emptyValues(): FeedValues {
  return {
    id: newFeedID(),
    name: "",
    provider: "splunk-hec",
    endpointUrl: "",
    tokenRef: "",
    intervalSeconds: 300,
    batchSize: 100,
    enabled: true,
    allowPrivateEndpoint: false,
    privateEgressCidrs: "",
    authScheme: "api_key",
    clientCertRef: "",
  };
}

export function AuditFeedPanel() {
  const { t, formatDateTime, formatNumber } = useTranslation();
  const canRead = useCan("audit:read");
  const canWrite = useCan("audit:write");
  const queryClient = useQueryClient();
  const available = typeof api.auditFeeds === "function" && typeof api.previewAuditFeed === "function" && typeof api.putAuditFeed === "function";
  const feeds = useApiQuery(["audit-feeds"], () => (available ? api.auditFeeds() : Promise.resolve({ items: [] })), { enabled: canRead && available });
  const [busy, setBusy] = useState<"review" | "save" | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [changeReason, setChangeReason] = useState("");
  const [operationError, setOperationError] = useState<string | null>(null);
  const [reviewed, setReviewed] = useState<{ plan: AuditFeedPreview; requestKey: string } | null>(null);
  const schema = useMemo(() => buildSchema(t), [t]);
  const form = useForm<FeedValues>({
    resolver: zodResolver(schema),
    mode: "onTouched",
    defaultValues: emptyValues(),
  });
  // The form has a complete default for every field; react-hook-form's generic
  // useWatch return remains DeepPartial even though this runtime invariant holds.
  const watchedValues = useWatch({ control: form.control }) as FeedValues;

  if (!available) return null;
  const feedItems = feeds.data?.items ?? [];
  const currentRequestKey = auditFeedRequestKey(watchedValues.id, auditFeedRequest(watchedValues));
  const reviewCurrent = reviewed?.requestKey === currentRequestKey && reviewed.plan.ready && reviewed.plan.effect_free;

  const save = form.handleSubmit(async (values) => {
    const request = auditFeedRequest(values);
    if (!reviewed || reviewed.requestKey !== auditFeedRequestKey(values.id, request) || !reviewed.plan.ready || !reviewed.plan.effect_free) {
      setOperationError(t("audit.feeds.reviewRequired"));
      return;
    }
    setBusy("save");
    setNotice(null);
    setOperationError(null);
    try {
      const edit_revision = feedItems.find((feed) => feed.id === values.id)?.edit_revision;
      await api.putAuditFeed(values.id, { ...request, ...(changeReason.trim() ? { reason: changeReason.trim() } : {}), edit_revision });
      form.reset(emptyValues());
      setReviewed(null);
      setNotice(t("audit.feeds.saved"));
      await queryClient.invalidateQueries({ queryKey: ["audit-feeds"] });
    } catch (error) {
      setOperationError(apiProblemMessage(error, t("audit.feeds.mutationFailed")));
    } finally {
      setBusy(null);
    }
  });

  const review = form.handleSubmit(async (values) => {
    setBusy("review");
    setNotice(null);
    setOperationError(null);
    setReviewed(null);
    const request = auditFeedRequest(values);
    try {
      const plan = await api.previewAuditFeed(values.id, request);
      if (!plan.ready || !plan.effect_free || plan.preview_writes.length !== 0 || plan.preview_external_effects.length !== 0) {
        throw new Error(t("audit.feeds.previewUnsafe"));
      }
      if (auditFeedRequestKey(values.id, plan.normalized_request) !== auditFeedRequestKey(values.id, request)) {
        throw new Error(t("audit.feeds.previewMismatch"));
      }
      setReviewed({ plan, requestKey: auditFeedRequestKey(values.id, request) });
    } catch (error) {
      setOperationError(apiProblemMessage(error, t("audit.feeds.previewFailed")));
    } finally {
      setBusy(null);
    }
  });

  function editFeed(feed: AuditFeed) {
    form.reset({
      id: feed.id,
      name: feed.name,
      provider: feed.provider,
      endpointUrl: feed.endpoint_url,
      tokenRef: feed.token_ref,
      intervalSeconds: feed.interval_seconds,
      batchSize: feed.batch_size,
      enabled: feed.enabled,
      allowPrivateEndpoint: feed.allow_private_endpoint,
      privateEgressCidrs: feed.private_egress_cidrs.join("\n"),
      authScheme: feed.auth_scheme ?? "api_key",
      clientCertRef: feed.client_cert_ref ?? "",
    });
    setNotice(null);
    setOperationError(null);
    setReviewed(null);
  }

  const columns: Array<DataGridColumn<AuditFeed>> = [
    {
      id: "destination",
      header: t("audit.feeds.destination"),
      cell: (feed) => (
        <span className="grid gap-1">
          <span className="font-medium">{feed.name}</span>
          <span className="font-mono text-xs text-muted-foreground">{feed.provider}</span>
          <span className="break-all font-mono text-xs text-muted-foreground">{feed.endpoint_url}</span>
          <span className="font-mono text-xs text-muted-foreground">{feed.token_ref}</span>
        </span>
      ),
    },
    {
      id: "status",
      header: t("audit.feeds.status"),
      cell: (feed) => (
        <span className="grid gap-1">
          <StatusBadge value={feed.status} label={statusLabel(feed.status, t)} tone={statusTone(feed.status)} />
          <span className="text-xs text-muted-foreground">{feed.enabled ? t("audit.feeds.enabled") : t("audit.feeds.disabled")}</span>
        </span>
      ),
    },
    {
      id: "lag",
      header: t("audit.feeds.lag"),
      cell: (feed) => (
        <span className="grid gap-1">
          <strong>{t("audit.feeds.recordCount", { count: formatNumber(feed.lag_records) })}</strong>
          <span className="text-xs text-muted-foreground">{t("audit.feeds.sequence", { sequence: formatNumber(feed.last_delivered_sequence) })}</span>
        </span>
      ),
    },
    {
      id: "delivery",
      header: t("audit.feeds.delivery"),
      cell: (feed) => (
        <span className="grid gap-1 text-xs">
          <span>{t("audit.feeds.attempts", { count: formatNumber(feed.attempts) })}</span>
          <span>{t("audit.feeds.nextRun", { time: formatDateTime(feed.next_attempt_at || feed.next_run_at) })}</span>
          {feed.last_error_code ? <span className="text-risk-critical">{reasonLabel(feed.last_error_code, t)}</span> : null}
          {feed.status === "failed" && feed.enabled ? <span>{t("audit.feeds.triesAgain")}</span> : null}
          {feed.collector_request_id ? <span className="font-mono text-muted-foreground">{feed.collector_request_id}</span> : null}
        </span>
      ),
    },
    ...(canWrite
      ? [
          {
            id: "actions",
            header: t("audit.feeds.actions"),
            cell: (feed: AuditFeed) => (
              <Button type="button" size="sm" variant="outline" onClick={() => editFeed(feed)}>
                {t("audit.feeds.edit")}
              </Button>
            ),
          } satisfies DataGridColumn<AuditFeed>,
        ]
      : []),
  ];

  let state: DataGridState = "ready";
  let stateTitle: string | undefined;
  let stateMessage: string | undefined;
  if (!canRead) {
    state = "permission-denied";
    stateTitle = t("audit.feeds.permissionDenied");
  } else if (feeds.loading) {
    state = "loading";
    stateMessage = t("audit.feeds.loading");
  } else if (feeds.error) {
    state = "error";
    stateTitle = t("audit.feeds.loadFailed");
    stateMessage = feeds.error;
  } else if (feedItems.length === 0) {
    state = "empty";
    stateTitle = t("audit.feeds.empty");
    stateMessage = t("audit.feeds.emptyBody");
  }

  return (
    <section className="grid gap-4 rounded-panel border border-border p-comfortable" aria-labelledby="audit-feeds-heading">
      <div>
        <h2 id="audit-feeds-heading" className="text-lg font-semibold">
          {t("audit.feeds.heading")}
        </h2>
        <p className="mt-1 max-w-4xl text-sm text-muted-foreground">{t("audit.feeds.description")}</p>
      </div>

      <DataGrid
        ariaLabel={t("audit.feeds.listLabel")}
        rows={feedItems}
        columns={columns}
        getRowId={(feed) => feed.id}
        state={state}
        stateTitle={stateTitle}
        stateMessage={stateMessage}
        emptyStateHeadingAs="h3"
        virtualization={false}
      />
      <p className="text-sm text-muted-foreground">{t("audit.feeds.recoveryBoundary")}</p>

      {canWrite ? (
        <form aria-label={t("audit.feeds.configure")} className="grid gap-4 rounded-control border border-border p-3" onSubmit={save}>
          <h3 className="font-medium">{t("audit.feeds.configure")}</h3>
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            <Field label={t("audit.feeds.id")} error={form.formState.errors.id?.message} required>
              {(control) => <Input {...control} {...form.register("id")} />}
            </Field>
            <Field label={t("audit.feeds.name")} error={form.formState.errors.name?.message} required>
              {(control) => <Input {...control} {...form.register("name")} />}
            </Field>
            <Field label={t("audit.feeds.provider")} required>
              {(control) => (
                <Select {...control} {...form.register("provider")}>
                  <option value="splunk-hec">{t("audit.feeds.provider.splunk")}</option>
                  <option value="sentinel">{t("audit.feeds.provider.sentinel")}</option>
                  <option value="syslog">{t("audit.feeds.provider.syslog")}</option>
                  <option value="elastic">{t("audit.feeds.provider.elastic")}</option>
                </Select>
              )}
            </Field>
            <Field
              label={t("audit.feeds.endpoint")}
              description={watchedValues.provider === "syslog" ? t("audit.feeds.syslogEndpointHelp") : undefined}
              error={form.formState.errors.endpointUrl?.message}
              required
            >
              {(control) => <Input {...control} type="url" placeholder={t("audit.feeds.endpointPlaceholder")} {...form.register("endpointUrl")} />}
            </Field>
            <Field
              label={t("audit.feeds.tokenRef")}
              description={t("audit.feeds.tokenRefHelp")}
              error={form.formState.errors.tokenRef?.message}
              required={watchedValues.provider !== "syslog"}
            >
              {(control) => <Input {...control} placeholder={t("audit.feeds.tokenRefPlaceholder")} autoComplete="off" {...form.register("tokenRef")} />}
            </Field>
            {watchedValues.provider === "syslog" ? (
              <Field
                label={t("audit.feeds.clientCertRef")}
                description={t("audit.feeds.clientCertRefHelp")}
                error={form.formState.errors.clientCertRef?.message}
              >
                {(control) => <Input {...control} placeholder={t("audit.feeds.tokenRefPlaceholder")} autoComplete="off" {...form.register("clientCertRef")} />}
              </Field>
            ) : null}
            {watchedValues.provider === "elastic" ? (
              <Field label={t("audit.feeds.authScheme")} description={t("audit.feeds.authSchemeHelp")} required>
                {(control) => (
                  <Select {...control} {...form.register("authScheme")}>
                    <option value="api_key">{t("audit.feeds.authScheme.apiKey")}</option>
                    <option value="basic">{t("audit.feeds.authScheme.basic")}</option>
                    <option value="bearer">{t("audit.feeds.authScheme.bearer")}</option>
                  </Select>
                )}
              </Field>
            ) : null}
            <Field label={t("audit.feeds.interval")} error={form.formState.errors.intervalSeconds?.message} required>
              {(control) => <Input {...control} type="number" min={60} max={86400} {...form.register("intervalSeconds", { valueAsNumber: true })} />}
            </Field>
            <Field label={t("audit.feeds.batch")} error={form.formState.errors.batchSize?.message} required>
              {(control) => <Input {...control} type="number" min={1} max={500} {...form.register("batchSize", { valueAsNumber: true })} />}
            </Field>
            <Field
              label={t("audit.feeds.cidrs")}
              description={t("audit.feeds.cidrsHelp")}
              error={form.formState.errors.privateEgressCidrs?.message}
              className="md:col-span-2"
            >
              {(control) => <Textarea {...control} rows={2} placeholder="10.20.0.0/16" {...form.register("privateEgressCidrs")} />}
            </Field>
          </div>
          <div className="flex flex-wrap items-center gap-5">
            <label className="inline-flex items-center gap-2 text-sm">
              <Checkbox {...form.register("enabled")} />
              {t("audit.feeds.enabledLabel")}
            </label>
            <label className="inline-flex items-center gap-2 text-sm">
              <Checkbox {...form.register("allowPrivateEndpoint")} />
              {t("audit.feeds.privateEndpoint")}
            </label>
          </div>
          {operationError ? (
            <p role="alert" className="text-sm text-risk-critical">
              {operationError}
            </p>
          ) : null}
          {notice ? (
            <p role="status" className="text-sm text-status-success">
              {notice}
            </p>
          ) : null}
          {reviewed ? <AuditFeedReview plan={reviewed.plan} current={reviewCurrent} /> : null}
          {reviewed && !reviewCurrent ? (
            <p role="status" className="text-sm text-status-warning">
              {t("audit.feeds.reviewChanged")}
            </p>
          ) : null}
          <label className="grid gap-1 text-sm">
            <span>{t("governance.feed.reason")}</span>
            <input
              className="min-h-10 rounded-md border border-border bg-background px-3 py-2"
              value={changeReason}
              onChange={(event) => setChangeReason(event.target.value)}
            />
          </label>
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" disabled={busy !== null} onClick={() => void review()}>
              {busy === "review" ? t("audit.feeds.reviewing") : t("audit.feeds.review")}
            </Button>
            <Button type="submit" disabled={busy !== null || !reviewCurrent}>
              {busy === "save" ? t("audit.feeds.saving") : t("audit.feeds.save")}
            </Button>
          </div>
        </form>
      ) : null}
    </section>
  );
}

function auditFeedRequest(values: FeedValues): AuditFeedRequest {
  return {
    name: values.name.trim(),
    provider: values.provider,
    endpoint_url: values.endpointUrl.trim(),
    token_ref: values.tokenRef.trim(),
    interval_seconds: values.intervalSeconds,
    batch_size: values.batchSize,
    enabled: values.enabled,
    allow_private_endpoint: values.allowPrivateEndpoint,
    private_egress_cidrs: values.allowPrivateEndpoint ? lines(values.privateEgressCidrs) : [],
    ...(values.provider === "elastic" ? { auth_scheme: values.authScheme } : {}),
    ...(values.provider === "syslog" && values.clientCertRef.trim() !== "" ? { client_cert_ref: values.clientCertRef.trim() } : {}),
  };
}

function auditFeedRequestKey(id: string, request: AuditFeedRequest): string {
  return JSON.stringify({
    id: id.trim(),
    request: {
      name: request.name.trim(),
      provider: request.provider,
      endpoint_url: request.endpoint_url.trim(),
      token_ref: request.token_ref.trim(),
      interval_seconds: request.interval_seconds,
      batch_size: request.batch_size,
      enabled: request.enabled,
      allow_private_endpoint: request.allow_private_endpoint ?? false,
      private_egress_cidrs: request.private_egress_cidrs ?? [],
      auth_scheme: request.auth_scheme ?? "",
      client_cert_ref: request.client_cert_ref ?? "",
    },
  });
}

function AuditFeedReview({ plan, current }: { plan: AuditFeedPreview; current: boolean }) {
  const { t } = useTranslation();
  return (
    <section className="grid gap-4 rounded-control border border-brand-accent/40 bg-brand-accent/5 p-4" aria-labelledby="audit-feed-review-heading">
      <div>
        <h4 id="audit-feed-review-heading" className="font-semibold">
          {t("audit.feeds.reviewHeading")}
        </h4>
        <p className="mt-1 text-sm text-muted-foreground">{plan.guidance}</p>
      </div>
      <dl className="grid gap-3 text-sm sm:grid-cols-2 xl:grid-cols-4">
        <ReviewFact label={t("audit.feeds.reviewDestination")} value={plan.endpoint_host} mono />
        <ReviewFact label={t("audit.feeds.reviewCredential")} value={plan.normalized_request.token_ref} mono />
        {plan.normalized_request.client_cert_ref ? (
          <ReviewFact label={t("audit.feeds.reviewClientCert")} value={plan.normalized_request.client_cert_ref} mono />
        ) : null}
        {plan.normalized_request.auth_scheme ? <ReviewFact label={t("audit.feeds.reviewAuthScheme")} value={plan.normalized_request.auth_scheme} mono /> : null}
        <ReviewFact label={t("audit.feeds.reviewPermission")} value={plan.required_permission} mono />
        <ReviewFact label={t("audit.feeds.reviewState")} value={current ? t("audit.feeds.reviewCurrent") : t("audit.feeds.reviewStale")} />
      </dl>
      <div className="grid gap-4 text-sm lg:grid-cols-2">
        <ReviewList title={t("audit.feeds.reviewWrites")} items={plan.execution_writes} />
        <ReviewList title={t("audit.feeds.reviewEffects")} items={plan.execution_external_effects} empty={t("audit.feeds.reviewNoEffects")} />
        <ReviewList title={t("audit.feeds.reviewProof")} items={plan.verification_steps} />
        <ReviewList title={t("audit.feeds.reviewRecovery")} items={plan.recovery_steps} />
      </div>
    </section>
  );
}

function ReviewFact({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div>
      <dt className="font-medium text-muted-foreground">{label}</dt>
      <dd className={`mt-1 break-all ${mono ? "font-mono text-xs" : ""}`}>{value}</dd>
    </div>
  );
}

function ReviewList({ title, items, empty }: { title: string; items: string[]; empty?: string }) {
  return (
    <section>
      <h5 className="font-medium">{title}</h5>
      {items.length ? (
        <ul className="mt-1 list-disc space-y-1 pl-5 text-muted-foreground">
          {items.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      ) : (
        <p className="mt-1 text-muted-foreground">{empty}</p>
      )}
    </section>
  );
}

function lines(value: string): string[] {
  return value
    .split(/[\n,]/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function newFeedID(): string {
  return typeof crypto !== "undefined" && typeof crypto.randomUUID === "function" ? crypto.randomUUID() : "00000000-0000-4000-8000-000000000052";
}

function statusTone(status: AuditFeed["status"]): "success" | "warning" | "critical" | "info" | "neutral" {
  if (status === "delivered") return "success";
  if (status === "failed") return "critical";
  if (status === "retrying") return "warning";
  if (status === "queued" || status === "delivering") return "info";
  return "neutral";
}

// The server answers one of a fixed set of words; a newer word is shown as it is.
function reasonLabel(code: string, t: ReturnType<typeof useTranslation>["t"]): string {
  const reasons: Record<string, () => string> = {
    collector_source_unavailable: () => t("audit.feeds.reason.source"),
    credential_unavailable: () => t("audit.feeds.reason.credential"),
    receiver_ca_unreadable: () => t("audit.feeds.reason.receiverCa"),
    client_certificate_unreadable: () => t("audit.feeds.reason.clientCertificate"),
    receiver_name_not_found: () => t("audit.feeds.reason.nameNotFound"),
    receiver_refused_connection: () => t("audit.feeds.reason.connectionRefused"),
    receiver_certificate_untrusted: () => t("audit.feeds.reason.untrusted"),
    tls_handshake_failed: () => t("audit.feeds.reason.tls"),
    endpoint_refused: () => t("audit.feeds.reason.endpoint"),
    collector_rejected_records: () => t("audit.feeds.reason.records"),
    collector_http_error: () => t("audit.feeds.reason.http"),
    collector_timeout: () => t("audit.feeds.reason.timeout"),
    collector_transport_error: () => t("audit.feeds.reason.transport"),
    superseded_by_new_settings: () => t("audit.feeds.reason.superseded"),
    collector_retry_scheduled: () => t("audit.feeds.reason.retry"),
  };
  return reasons[code]?.() ?? code;
}

function statusLabel(status: AuditFeed["status"], t: ReturnType<typeof useTranslation>["t"]): string {
  switch (status) {
    case "queued":
      return t("audit.feeds.status.queued");
    case "delivering":
      return t("audit.feeds.status.delivering");
    case "retrying":
      return t("audit.feeds.status.retrying");
    case "delivered":
      return t("audit.feeds.status.delivered");
    case "failed":
      return t("audit.feeds.status.failed");
    default:
      return t("audit.feeds.status.notStarted");
  }
}
