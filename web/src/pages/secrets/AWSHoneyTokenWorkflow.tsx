import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/lib/access";
import { Dialog } from "@/components/Dialog";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm, useWatch } from "react-hook-form";
import { z } from "zod";
import { Button } from "@/components/ui/button";
import { ErrorState } from "@/components/StatePrimitives";
import { useCan } from "@/components/rbac";
import { formatDateTime } from "@/i18n/format";
import { useTranslation } from "@/i18n/I18nProvider";
import {
  api,
  type AWSHoneyAccountCatalog,
  type AWSHoneyToken,
  type AWSHoneyTokenCreateRequest,
  type AWSHoneyTokenCreateResponse,
  type AWSHoneyTokenDetail,
  type AWSHoneyTokenList,
  type AWSHoneyTokenPreview,
} from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { RevealPanel } from "./SecretsPageParts";

type DecoyForm = { accountID: string; name: string; placement: string; ttlSeconds: number };

const visibleStates = ["active", "triggered", "retiring", "retirement_failed", "revoked", "failed"] as const;
function isVisibleState(value: string): value is AWSHoneyToken["state"] {
  return visibleStates.some((state) => state === value);
}

type Account = AWSHoneyAccountCatalog["accounts"][number];

function matchesPlan(plan: AWSHoneyTokenPreview, request: AWSHoneyTokenCreateRequest, account: Account | undefined) {
  const deny = plan.iam_actions.indexOf("iam.install_and_verify_deny_all");
  return (
    account &&
    request.account_id === account.id &&
    plan.account_attachment_id === account.id &&
    plan.aws_account_id === account.account_id &&
    plan.name === request.name &&
    plan.placement === request.placement &&
    plan.ttl_seconds === request.ttl_seconds &&
    plan.effect_free === true &&
    plan.remote_authority_checked === false &&
    plan.preview_fingerprint?.trim() &&
    JSON.stringify(plan.regions) === JSON.stringify(account.regions) &&
    deny >= 0 &&
    plan.iam_actions.indexOf("iam.create_access_key") > deny
  );
}

function sameKey(item: AWSHoneyToken, detail: AWSHoneyTokenDetail) {
  return (
    item.id === detail.id &&
    detail.kind === "aws" &&
    !!item.aws_access_key_id &&
    item.aws_access_key_id === detail.aws_access_key_id &&
    !!item.aws_account_config_id &&
    item.aws_account_config_id === detail.aws_account_config_id &&
    !!item.aws_account_id &&
    item.aws_account_id === detail.aws_account_id &&
    !!item.aws_lease_id &&
    item.aws_lease_id === detail.aws_lease_id &&
    detail.lease?.id === item.aws_lease_id
  );
}

export function AWSHoneyTokenWorkflow() {
  const { user } = useAuth();
  const storeRead = useCan("secrets:read");
  const storeWrite = useCan("secrets:write");
  const decoyRead = useCan("decoys:read");
  const decoyWrite = useCan("decoys:write");
  const canRead = (storeRead && hasPermission(user, "secrets:read")) || (decoyRead && hasPermission(user, "decoys:read"));
  const canWrite = (storeWrite && hasPermission(user, "secrets:write")) || (decoyWrite && hasPermission(user, "decoys:write"));
  if (!user?.tenant_id || !user.subject || !canRead) return null;
  const scope = JSON.stringify([user.tenant_id, user.subject, [...(user.permissions ?? [])].sort(), [...(user.roles ?? [])].sort(), canWrite]);
  return <ScopedAWSHoneyTokens key={scope} canWrite={canWrite} />;
}

// Keep one-time access keys in this mount only. No secret belongs in the
// query cache, including when a previous user's response arrives late.
function ScopedAWSHoneyTokens({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation();
  const [scope] = useState(() => crypto.randomUUID());
  const current = useRef(true);
  useLayoutEffect(() => {
    current.current = true;
    return () => {
      current.current = false;
    };
  }, []);
  const [removal, setRemoval] = useState<AWSHoneyToken | null>(null);
  const queryClient = useQueryClient();
  const accountQuery = useApiQuery(["aws-honey", scope, "accounts"], () => api.listAWSHoneyAccounts());
  const inventoryQuery = useApiQuery(["aws-honey", scope, "inventory"], () => api.listAWSHoneyTokens());
  const catalog: AWSHoneyAccountCatalog | null = accountQuery.error ? null : accountQuery.data;
  const [extraItems, setExtraItems] = useState<AWSHoneyToken[]>([]);
  const [extraCursor, setExtraCursor] = useState<string | null>(null);
  const [selectedID, setSelectedID] = useState("");
  const detailQuery = useApiQuery(["aws-honey", scope, "detail", selectedID], () => api.getAWSHoneyToken(selectedID), { enabled: Boolean(selectedID) });
  const records = inventoryQuery.error
    ? []
    : [...(inventoryQuery.data?.items ?? []), ...extraItems.filter((item) => !inventoryQuery.data?.items.some((first) => first.id === item.id))];
  const requested = records.find((item) => item.id === selectedID);
  const mismatch = !!detailQuery.data && (!requested || !sameKey(requested, detailQuery.data));
  const selected: AWSHoneyTokenDetail | null = !detailQuery.error && !mismatch ? detailQuery.data : null;
  // Removal is terminal for this exact key. A fresh investigation can confirm
  // completion while the loaded inventory still shows a pending retry.
  const items = records.map((item) =>
    item.id === selected?.id && selected.state === "revoked" && selected.lease.revocation_status === "completed" && item.state !== "revoked"
      ? { ...item, state: "revoked" as const }
      : item,
  );
  const nextCursor = inventoryQuery.error ? "" : (extraCursor ?? inventoryQuery.data?.next_cursor ?? "");
  const schema = useMemo(
    () =>
      z
        .object({
          accountID: z.string().min(1, t("secrets.awsHoney.accountRequired")),
          name: z.string().trim().min(1, t("secrets.awsHoney.nameInvalid")).max(128, t("secrets.awsHoney.nameInvalid")),
          placement: z.string().trim().min(1, t("secrets.awsHoney.placementInvalid")).max(256, t("secrets.awsHoney.placementInvalid")),
          ttlSeconds: z.number().int(t("secrets.awsHoney.ttlInvalid")).positive(t("secrets.awsHoney.ttlInvalid")),
        })
        .superRefine((value, context) => {
          const attached = catalog?.accounts.find((entry) => entry.id === value.accountID);
          if (attached && (value.ttlSeconds < 2 * attached.poll_interval_seconds || value.ttlSeconds > attached.max_ttl_seconds)) {
            context.addIssue({ code: "custom", path: ["ttlSeconds"], message: t("secrets.awsHoney.ttlInvalid") });
          }
        }),
    [catalog, t],
  );
  const {
    control,
    register,
    handleSubmit,
    setValue,
    reset,
    formState: { errors: formErrors },
  } = useForm<DecoyForm>({
    resolver: zodResolver(schema),
    mode: "onTouched",
    defaultValues: { accountID: "", name: "", placement: "", ttlSeconds: 86400 },
  });
  const accountID = useWatch({ control, name: "accountID" });
  const [revealed, setRevealed] = useState<AWSHoneyTokenCreateResponse | null>(null);
  const [preview, setPreview] = useState<AWSHoneyTokenPreview | null>(null);
  const [reviewedRequest, setReviewedRequest] = useState<AWSHoneyTokenCreateRequest | null>(null);
  const [pendingKey, setPendingKey] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!accountID && catalog?.accounts[0]) {
      setValue("accountID", catalog.accounts[0].id);
      setValue("ttlSeconds", Math.min(86400, catalog.accounts[0].max_ttl_seconds));
    }
  }, [accountID, catalog, setValue]);

  function refresh() {
    setExtraItems([]);
    setExtraCursor(null);
    void queryClient.invalidateQueries({ queryKey: ["aws-honey", scope] });
  }

  function updateInventory(item: AWSHoneyToken) {
    queryClient.setQueryData<AWSHoneyTokenList>(["aws-honey", scope, "inventory"], (current) => ({
      items: [item, ...(current?.items ?? []).filter((other) => other.id !== item.id)],
      next_cursor: current?.next_cursor ?? "",
    }));
  }

  function updateInventoryState(id: string, state: string) {
    if (!isVisibleState(state)) return;
    queryClient.setQueryData<AWSHoneyTokenList>(["aws-honey", scope, "inventory"], (current) =>
      current ? { ...current, items: current.items.map((item) => (item.id === id ? { ...item, state } : item)) } : current,
    );
    setExtraItems((current) => current.map((item) => (item.id === id ? { ...item, state } : item)));
  }

  function invalidatePreview() {
    setPreview(null);
    setReviewedRequest(null);
    setPendingKey(null);
  }

  const account = catalog?.accounts.find((entry) => entry.id === accountID);

  function stateLabel(state: AWSHoneyToken["state"]) {
    switch (state) {
      case "active":
        return t("secrets.awsHoney.stateActive");
      case "triggered":
        return t("secrets.awsHoney.stateTriggered");
      case "retiring":
        return t("secrets.awsHoney.stateRetiring");
      case "retirement_failed":
        return t("secrets.awsHoney.stateRetirementFailed");
      case "revoked":
        return t("secrets.awsHoney.stateRevoked");
      default:
        return t("secrets.awsHoney.stateFailed");
    }
  }

  function actionLabel(action: string) {
    switch (action) {
      case "iam.create_tagged_user":
        return t("secrets.awsHoney.actionCreateUser");
      case "iam.install_and_verify_deny_all":
        return t("secrets.awsHoney.actionDenyAll");
      case "iam.create_access_key":
        return t("secrets.awsHoney.actionCreateKey");
      case "cloudtrail.queue_monitor":
        return t("secrets.awsHoney.actionMonitor");
      default:
        return action;
    }
  }

  async function review(values: DecoyForm) {
    if (!current.current || !canWrite || busy || !account || account.id !== values.accountID) return;
    setPreview(null);
    setReviewedRequest(null);
    setBusy(true);
    setError(null);
    try {
      const request = { account_id: values.accountID, name: values.name, placement: values.placement, ttl_seconds: values.ttlSeconds };
      const result = await api.previewAWSHoneyToken(request);
      if (!current.current) return;
      if (!matchesPlan(result, request, account)) {
        setError(t("secrets.awsHoney.changedPlan"));
        return;
      }
      setReviewedRequest(request);
      setPreview(result);
    } catch (cause) {
      setError(apiProblemMessage(cause, t("secrets.awsHoney.reviewFailed")));
    } finally {
      setBusy(false);
    }
  }

  async function plant() {
    if (!current.current || !canWrite || busy || !reviewedRequest || !preview?.ready || !matchesPlan(preview, reviewedRequest, account)) return;
    setBusy(true);
    setError(null);
    const key = pendingKey ?? crypto.randomUUID();
    setPendingKey(key);
    try {
      const created = await api.createAWSHoneyToken(
        {
          ...reviewedRequest,
          preview_fingerprint: preview.preview_fingerprint,
        },
        key,
      );
      if (!current.current) return;
      if (
        created.aws_account_config_id !== reviewedRequest.account_id ||
        created.aws_account_id !== preview.aws_account_id ||
        created.name !== reviewedRequest.name ||
        created.placement !== reviewedRequest.placement ||
        !created.id ||
        !created.secret_access_key ||
        !created.access_key_id ||
        created.access_key_id !== created.aws_access_key_id
      ) {
        setError(t("secrets.awsHoney.checkInventory"));
        setPreview(null);
        setReviewedRequest(null);
        refresh();
        return;
      }
      setRevealed(created);
      setPendingKey(null);
      setPreview(null);
      setReviewedRequest(null);
      reset({ accountID: reviewedRequest.account_id, name: "", placement: "", ttlSeconds: reviewedRequest.ttl_seconds });
      updateInventory({
        id: created.id,
        kind: "aws",
        name: created.name,
        placement: created.placement,
        state: "active",
        created_at: created.created_at,
        aws_access_key_id: created.aws_access_key_id,
        aws_account_config_id: created.aws_account_config_id,
        aws_account_id: created.aws_account_id,
        aws_lease_id: created.aws_lease_id,
        aws_poll_interval_seconds: created.aws_poll_interval_seconds,
        aws_regions: created.aws_regions,
        alarm_generation: created.alarm_generation,
      });
      setSelectedID(created.id);
      void queryClient.invalidateQueries({ queryKey: ["aws-honey", scope] });
    } catch (cause) {
      setPreview(null);
      setReviewedRequest(null);
      setError(apiProblemMessage(cause, t("secrets.awsHoney.plantFailed")));
    } finally {
      setBusy(false);
    }
  }

  function inspect(id: string) {
    setSelectedID(id);
    setError(null);
    if (selectedID === id) detailQuery.refetch();
  }

  async function retire(target: AWSHoneyToken) {
    if (!current.current || !canWrite || busy || removal !== target) return;
    const { id } = target;
    setBusy(true);
    setError(null);
    try {
      const detail = await api.retireAWSHoneyToken(id);
      if (!current.current) return;
      if (!sameKey(target, detail)) {
        setError(t("secrets.awsHoney.checkInventory"));
        refresh();
        return;
      }
      setSelectedID(id);
      queryClient.setQueryData(["aws-honey", scope, "detail", id], detail);
      updateInventoryState(id, detail.state);
      if (revealed?.id === id) setRevealed(null);
      void queryClient.invalidateQueries({ queryKey: ["aws-honey", scope] });
    } catch (cause) {
      setError(apiProblemMessage(cause, t("secrets.awsHoney.retireFailed")));
    } finally {
      setRemoval(null);
      setBusy(false);
    }
  }

  async function rearm(target: AWSHoneyToken) {
    if (!current.current || !canWrite || busy || target.state !== "triggered") return;
    const { id } = target;
    setBusy(true);
    try {
      const detail = await api.rearmAWSHoneyToken(id);
      if (!current.current) return;
      if (!sameKey(target, detail)) {
        setError(t("secrets.awsHoney.checkInventory"));
        refresh();
        return;
      }
      queryClient.setQueryData(["aws-honey", scope, "detail", id], detail);
      updateInventoryState(id, detail.state);
      void queryClient.invalidateQueries({ queryKey: ["aws-honey", scope] });
    } catch (cause) {
      setError(apiProblemMessage(cause, t("secrets.awsHoney.rearmFailed")));
    } finally {
      setBusy(false);
    }
  }

  async function loadMore() {
    if (!nextCursor) return;
    setBusy(true);
    try {
      const result = await api.listAWSHoneyTokens(nextCursor);
      setExtraItems((current) => [...current, ...result.items]);
      setExtraCursor(result.next_cursor ?? "");
    } catch (cause) {
      setError(apiProblemMessage(cause, t("secrets.awsHoney.readFailed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="aws-honeytoken-heading" className="grid gap-4 border-y border-border py-4">
      <div>
        <h2 id="aws-honeytoken-heading" className="text-title font-semibold">
          {t("secrets.awsHoney.heading")}
        </h2>
        <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("secrets.awsHoney.description")}</p>
        {catalog ? <p className="mt-1 max-w-3xl text-xs text-muted-foreground">{t("secrets.awsHoney.reviewDetectionScope")}</p> : null}
      </div>
      {error || accountQuery.errorValue || inventoryQuery.errorValue || detailQuery.errorValue ? (
        <ErrorState title={t("secrets.awsHoney.error")}>
          {error || apiProblemMessage(accountQuery.errorValue || inventoryQuery.errorValue || detailQuery.errorValue, t("secrets.awsHoney.readFailed"))}
        </ErrorState>
      ) : null}
      {catalog && catalog.accounts.length === 0 ? <p className="text-sm text-muted-foreground">{t("secrets.awsHoney.noAccount")}</p> : null}
      {canWrite && account ? (
        <form onSubmit={(event) => void handleSubmit(review)(event)}>
          <fieldset disabled={busy} className="grid max-w-xl gap-3">
            <label className="grid gap-1 text-sm">
              <span>{t("secrets.awsHoney.account")}</span>
              <select
                className="rounded-md border border-border bg-background px-3 py-2"
                aria-label={t("secrets.awsHoney.account")}
                {...register("accountID", {
                  onChange: (event) => {
                    const next = catalog?.accounts.find((entry) => entry.id === event.target.value);
                    if (next) setValue("ttlSeconds", Math.min(86400, next.max_ttl_seconds));
                    invalidatePreview();
                  },
                })}
              >
                {catalog?.accounts.map((entry) => (
                  <option key={entry.id} value={entry.id}>
                    {entry.id} ({entry.account_id})
                  </option>
                ))}
              </select>
              {formErrors.accountID ? (
                <span role="alert" className="text-xs text-destructive">
                  {formErrors.accountID.message}
                </span>
              ) : null}
            </label>
            <p className="text-xs text-muted-foreground">
              {t("secrets.awsHoney.regions")}: {account.regions.join(", ")}
            </p>
            <label className="grid gap-1 text-sm">
              <span>{t("secrets.honeytokens.name")}</span>
              <input
                className="rounded-md border border-border bg-background px-3 py-2"
                aria-label={t("secrets.honeytokens.name")}
                maxLength={128}
                {...register("name", { onChange: invalidatePreview })}
              />
              {formErrors.name ? (
                <span role="alert" className="text-xs text-destructive">
                  {formErrors.name.message}
                </span>
              ) : null}
            </label>
            <label className="grid gap-1 text-sm">
              <span>{t("secrets.honeytokens.placement")}</span>
              <input
                className="rounded-md border border-border bg-background px-3 py-2"
                aria-label={t("secrets.honeytokens.placement")}
                maxLength={256}
                {...register("placement", { onChange: invalidatePreview })}
              />
              {formErrors.placement ? (
                <span role="alert" className="text-xs text-destructive">
                  {formErrors.placement.message}
                </span>
              ) : null}
            </label>
            <label className="grid gap-1 text-sm">
              <span>{t("secrets.awsHoney.ttl")}</span>
              <input
                className="rounded-md border border-border bg-background px-3 py-2"
                aria-label={t("secrets.awsHoney.ttl")}
                type="number"
                min={2 * account.poll_interval_seconds}
                max={account.max_ttl_seconds}
                {...register("ttlSeconds", { valueAsNumber: true, onChange: invalidatePreview })}
              />
              {formErrors.ttlSeconds ? (
                <span role="alert" className="text-xs text-destructive">
                  {formErrors.ttlSeconds.message}
                </span>
              ) : null}
            </label>
            <Button type="submit" disabled={busy}>
              {t("secrets.awsHoney.review")}
            </Button>
          </fieldset>
        </form>
      ) : null}
      {canWrite && preview && reviewedRequest && matchesPlan(preview, reviewedRequest, account) ? (
        <section aria-label={t("secrets.awsHoney.reviewHeading")} className="grid max-w-2xl gap-2 rounded-control border border-border p-4 text-sm">
          <h3 className="font-semibold">{t("secrets.awsHoney.reviewHeading")}</h3>
          <p>{t("secrets.awsHoney.reviewNoEffects")}</p>
          {!preview.remote_authority_checked ? <p>{t("secrets.awsHoney.remoteUnchecked")}</p> : null}
          <p>
            {preview.name} · {preview.placement} · {preview.aws_account_id} · {preview.ttl_seconds} {t("secrets.awsHoney.seconds")}
          </p>
          <p>
            {t("secrets.awsHoney.regions")}: {preview.regions.join(", ")}
          </p>
          <p>{t("secrets.awsHoney.reviewDetectionScope")}</p>
          <h4 className="font-medium">{t("secrets.awsHoney.iamActions")}</h4>
          <ul className="list-disc pl-5">
            {preview.iam_actions.map((action) => (
              <li key={action}>{actionLabel(action)}</li>
            ))}
          </ul>
          <p>
            {t("secrets.awsHoney.recovery")}: {t("secrets.awsHoney.reviewRecovery")}
          </p>
          <p>
            {t("secrets.awsHoney.verification")}: {t("secrets.awsHoney.reviewVerification")}
          </p>
          <Button type="button" disabled={busy || !preview.ready} onClick={() => void plant()}>
            {t("secrets.awsHoney.plant")}
          </Button>
        </section>
      ) : null}
      {canWrite && revealed ? (
        <div className="grid gap-2">
          <p className="text-sm">
            {t("secrets.awsHoney.accessKeyID")}: <code>{revealed.access_key_id}</code>
          </p>
          <RevealPanel title={t("secrets.awsHoney.revealTitle")} value={revealed.secret_access_key} onDismiss={() => setRevealed(null)}>
            {t("secrets.awsHoney.revealHelp")}
          </RevealPanel>
        </div>
      ) : null}
      <div className="flex items-center justify-between gap-3">
        <h3 className="font-semibold">{t("secrets.awsHoney.inventory")}</h3>
        <Button type="button" variant="outline" disabled={busy} onClick={() => void refresh()}>
          {t("secrets.honeytokens.refresh")}
        </Button>
      </div>
      {items.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("secrets.awsHoney.empty")}</p>
      ) : (
        <ul className="grid gap-3">
          {items.map((item) => (
            <li key={item.id} className="rounded-control border border-border p-3 text-sm">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <strong>{item.name}</strong>
                <span className={item.state === "triggered" || item.state === "retirement_failed" ? "font-semibold text-destructive" : "text-muted-foreground"}>
                  {stateLabel(item.state)}
                </span>
              </div>
              <p>
                {item.aws_access_key_id} · {item.placement}
              </p>
              <p>
                {t("secrets.honeytokens.created")}: {formatDateTime(item.created_at)}
              </p>
              <div className="mt-2 flex gap-2">
                <Button type="button" variant="outline" disabled={busy} onClick={() => void inspect(item.id)}>
                  {t("secrets.awsHoney.inspect")}
                </Button>
                {canWrite && item.state !== "revoked" && item.state !== "retiring" ? (
                  <Button type="button" variant="outline" disabled={busy || !!inventoryQuery.error} onClick={() => setRemoval(item)}>
                    {t(item.state === "retirement_failed" ? "secrets.awsHoney.retryRetire" : "secrets.awsHoney.retire")}
                  </Button>
                ) : null}
                {canWrite && item.state === "triggered" ? (
                  <Button type="button" variant="outline" disabled={busy || !!inventoryQuery.error} onClick={() => void rearm(item)}>
                    {t("secrets.awsHoney.rearm")}
                  </Button>
                ) : null}
              </div>
            </li>
          ))}
        </ul>
      )}
      {nextCursor ? (
        <Button type="button" variant="outline" disabled={busy} onClick={() => void loadMore()}>
          {t("secrets.honeytokens.loadMore")}
        </Button>
      ) : null}
      {canWrite && removal ? (
        <RemovalReview
          target={removal}
          listed={!inventoryQuery.error && items.some((item) => item === removal)}
          busy={busy}
          close={() => setRemoval(null)}
          confirm={() => void retire(removal)}
        />
      ) : null}
      {mismatch && !detailQuery.error && !inventoryQuery.error ? <p role="alert">{t("secrets.awsHoney.checkInventory")}</p> : null}
      {selected ? (
        <section aria-label={t("secrets.awsHoney.investigation")} className="grid gap-2 rounded-control border border-border p-3 text-sm">
          <div className="flex items-center justify-between gap-2">
            <h3 className="font-semibold">
              {selected.name} · {selected.aws_access_key_id}
            </h3>
            <Button type="button" variant="outline" disabled={busy} onClick={() => void inspect(selected.id)}>
              {t("secrets.honeytokens.refresh")}
            </Button>
          </div>
          <p>
            {t("secrets.awsHoney.iamStatus")}:{" "}
            {selected.lease.revocation_status === "completed"
              ? t("secrets.awsHoney.iamRemoved")
              : selected.lease.revocation_status === "pending"
                ? t("secrets.awsHoney.iamPending")
                : selected.lease.revocation_status === "failed"
                  ? t("secrets.awsHoney.iamFailed")
                  : t("secrets.awsHoney.iamPresent")}
          </p>
          {selected.monitoring.map((scan) => (
            <p key={scan.region}>
              {scan.region}: {t("secrets.awsHoney.lastScan")} {scan.last_success_at ? formatDateTime(scan.last_success_at) : t("secrets.awsHoney.never")};{" "}
              {t("secrets.awsHoney.watermark")} {formatDateTime(scan.watermark)} · {t("secrets.awsHoney.monitorStatus")}:{" "}
              {scan.delivery_status || t("secrets.awsHoney.never")}
              {scan.delivery_error ? t("secrets.awsHoney.monitorErrorDetail", { error: scan.delivery_error }) : ""}
              {scan.gap_since ? t("secrets.awsHoney.gapDetail", { time: formatDateTime(scan.gap_since) }) : ""}
            </p>
          ))}
          <h4 className="font-semibold">{t("secrets.awsHoney.events")}</h4>
          {selected.uses.length === 0 ? (
            <p>{t("secrets.awsHoney.noEvents")}</p>
          ) : (
            <ul className="grid gap-2">
              {selected.uses.map((use) => (
                <li key={use.event_id} className="rounded-sm border border-border p-2">
                  <p>
                    {t("secrets.awsHoney.eventID")} <code className="break-all">{use.event_id}</code>
                  </p>
                  <p>{t("secrets.awsHoney.eventTime", { time: formatDateTime(use.event_time) })}</p>
                  <p>{t("secrets.awsHoney.detectedAt", { time: formatDateTime(use.detected_at) })}</p>
                  {use.region} · {use.event_source}/{use.event_name} · {use.source_ip_address} · {use.error_code || t("secrets.awsHoney.noError")}
                </li>
              ))}
            </ul>
          )}
        </section>
      ) : null}
    </section>
  );
}

function RemovalReview({
  target,
  listed,
  busy,
  close,
  confirm,
}: {
  target: AWSHoneyToken;
  listed: boolean;
  busy: boolean;
  close: () => void;
  confirm: () => void;
}) {
  const { t } = useTranslation();
  // Each opening needs a fresh read. A key name can be reused after removal.
  const [attempt] = useState(() => crypto.randomUUID());
  const review = useApiQuery(["aws-honey", "removal", attempt, target.id], () => api.getAWSHoneyToken(target.id), { retry: false, gcTime: 0 });
  const fresh = review.data;
  const verified =
    listed &&
    !review.error &&
    fresh &&
    sameKey(target, fresh) &&
    fresh.name === target.name &&
    fresh.placement === target.placement &&
    fresh.state === target.state &&
    (fresh.alarm_generation ?? 0) === (target.alarm_generation ?? 0) &&
    (fresh.lease.state === "active" || fresh.lease.revocation_status === "failed");
  return (
    <Dialog
      open
      role="alertdialog"
      titleId="aws-removal-heading"
      descriptionId="aws-removal-help"
      onClose={() => {
        if (!busy) close();
      }}
    >
      <h3 id="aws-removal-heading" className="text-title font-semibold">
        {t("secrets.awsHoney.removalTitle")}
      </h3>
      <p id="aws-removal-help">{t("secrets.awsHoney.removalHelp")}</p>
      <div className="grid gap-1 break-all text-sm">
        <strong>{target.name}</strong>
        <span>{target.placement}</span>
        <p>
          {t("secrets.awsHoney.accountNumber")} <code>{target.aws_account_id}</code>
        </p>
        <p>
          {t("secrets.awsHoney.accessKeyID")} <code>{target.aws_access_key_id}</code>
        </p>
      </div>
      {review.loading || review.fetching ? (
        <p role="status">{t("secrets.awsHoney.checkingRemoval")}</p>
      ) : !verified ? (
        <p role="alert">{t("secrets.awsHoney.changedKey")}</p>
      ) : null}
      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" variant="outline" disabled={busy} onClick={close}>
          {t("source.cancel.19766ed6cc")}
        </Button>
        {verified && !review.fetching ? (
          <Button type="button" variant="destructive" disabled={busy} onClick={confirm}>
            {t("secrets.awsHoney.confirmRemoval")}
          </Button>
        ) : null}
      </div>
    </Dialog>
  );
}
