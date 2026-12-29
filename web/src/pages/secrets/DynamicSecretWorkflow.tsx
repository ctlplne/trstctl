import { useEffect, useMemo, useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { KeyRound, RotateCw, Trash2 } from "lucide-react";
import { useForm, useWatch } from "react-hook-form";
import { z } from "zod";
import { ErrorState, LoadingState, PermissionDeniedState, UnavailableState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { StepShell } from "@/components/wizard/StepShell";
import { useTranslation } from "@/i18n/I18nProvider";
import { ApiError, api, type DynamicLease, type DynamicLeasePreview, type DynamicLeaseRequest, type DynamicSecretConfiguredProvider } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useCapabilities, useCapabilityAction, useCapabilityExecution } from "@/lib/capabilities";
import { useApiQuery } from "@/lib/query";
import { formatCommandArgv, hasRemovalReceipt, leaseMetadataOnly } from "./SecretsPageParts";
import { DynamicSourceSetup, RequirementList, SourceActivation } from "./DynamicSourceSetup";
import { LeaseRequestHistory, pendingLeaseID } from "./LeaseRequestHistory";
import { DynamicLeaseEvidence } from "./DynamicLeaseEvidence";
import { TOTPSeedReplacePanel } from "./TOTPSeedReplacePanel";
import { useDynamicLeaseMetadata } from "./useDynamicLeaseMetadata";

type DynamicLeaseForm = {
  provider: string;
  role: string;
  ttlSeconds: number;
};

const preferredLeaseTTLSeconds = 900;
const preferredRenewalSeconds = 300;

function leaseBounds(provider: DynamicSecretConfiguredProvider) {
  return { minimum: provider.minimum_ttl_seconds ?? 1, maximum: provider.maximum_ttl_seconds };
}

function validLifetime(provider: DynamicSecretConfiguredProvider, ttl: number) {
  const { minimum, maximum } = leaseBounds(provider);
  return Number.isSafeInteger(ttl) && ttl >= minimum && (maximum === 0 || ttl <= maximum);
}

function defaultLeaseTiming(provider: DynamicSecretConfiguredProvider): { ttl: number; renewal: number } {
  const { minimum, maximum } = leaseBounds(provider);
  // An unbounded source reports zero. It still enforces its minimum.
  if (maximum === 0) return { ttl: Math.max(minimum, preferredLeaseTTLSeconds), renewal: preferredRenewalSeconds };
  // Leave room for renewal only if the initial credential can still be issued.
  const reserve = Math.min(preferredRenewalSeconds, Math.max(1, Math.floor(maximum / 3)));
  const ttl = Math.max(minimum, Math.min(preferredLeaseTTLSeconds, maximum - reserve));
  return { ttl, renewal: Math.min(reserve, Math.max(0, maximum - ttl)) };
}

function newDynamicLeaseIdempotencyKey(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") return `dynamic-lease-${globalThis.crypto.randomUUID()}`;
  return `dynamic-lease-${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

function requestKey(request: DynamicLeaseRequest): string {
  return JSON.stringify({ provider: request.provider, role: request.role, ttl_seconds: request.ttl_seconds });
}

function actionIsRunnable(enabled: boolean, state: string): boolean {
  return !enabled || state === "allowed" || state === "scoped";
}

// A239-L6: what revoking a lease does at this provider, from its configuration.
const revocationMessages = {
  confirmed: "secrets.dynamic.revocationConfirmed",
  ttl_only: "secrets.dynamic.revocationTTLOnly",
  deny_policy: "secrets.dynamic.revocationDenyPolicy",
} as const;

type DynamicWorkflowProps = { loadBlocked: boolean; setupRequest: number; closeSetup: () => void };

// Keep the catalog and lease hooks unmounted until the exact operation is available.
// A disabled store has a host setup path. A denial or a missing route does not.
export function DynamicSecretWorkflow(props: DynamicWorkflowProps) {
  const { t } = useTranslation();
  const { error } = useCapabilities();
  const access = useCapabilityExecution("F65", "listDynamicSecretProviders");
  const store = useCapabilityExecution("F63", "listSecrets");
  if (access.checking) return <LoadingState>{t("capabilities.loading")}</LoadingState>;
  if (error || (access.enforced && access.state === "unknown")) {
    return <UnavailableState title={t("secrets.source.unknown")}>{t("secrets.store.refresh")}</UnavailableState>;
  }
  if (access.state === "denied") return <PermissionDeniedState>{t("secrets.source.denied")}</PermissionDeniedState>;
  if (!access.runnable) {
    if (access.unavailable?.code === "dependency_not_configured" && store.unavailable?.code === "dependency_not_configured") {
      return <SourceActivation request={props.setupRequest} />;
    }
    return <UnavailableState title={t("secrets.dynamic.catalogFailed")}>{access.unavailable?.detail ?? t("secrets.store.refresh")}</UnavailableState>;
  }
  return <LiveDynamicSecretWorkflow {...props} />;
}

function LiveDynamicSecretWorkflow({ loadBlocked, setupRequest, closeSetup }: DynamicWorkflowProps) {
  const { t } = useTranslation();
  const capabilities = useCapabilities();
  const previewAction = useCapabilityAction("F65", "previewDynamicSecretLease");
  const issueAction = useCapabilityAction("F65", "issueDynamicSecretLease");
  const previewRunnable = actionIsRunnable(capabilities.enabled, previewAction.state);
  const issueRunnable = actionIsRunnable(capabilities.enabled, issueAction.state);
  const catalogQuery = useApiQuery(["dynamic-secret-providers"], () => api.dynamicSecretProviders(), { retry: false });
  const catalog = catalogQuery.data;
  const [step, setStep] = useState(0);
  const [review, setReview] = useState<{ requestKey: string; plan: DynamicLeasePreview } | null>(null);
  const [reviewBusy, setReviewBusy] = useState(false);
  const [issueBusy, setIssueBusy] = useState(false);
  const [lifecycleBusy, setLifecycleBusy] = useState<"renew" | "revoke" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pendingID, setPendingID] = useState("");
  const [retryable, setRetryable] = useState(false);
  const [issueKey, setIssueKey] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<DynamicLease | null>(null);
  const metadata = useDynamicLeaseMetadata(receipt);
  const lease = metadata.lease;
  const [credential, setCredential] = useState<{ leaseID: string; value: string } | null>(null);
  const [extendSeconds, setExtendSeconds] = useState("300");
  useEffect(() => {
    if (receipt && !metadata.active) setCredential(null);
  }, [receipt, metadata.active]);

  function describeLifetime(source: DynamicSecretConfiguredProvider) {
    const bounds = leaseBounds(source);
    if (bounds.maximum === 0) return t("secrets.dynamic.lifetimeMinimum", { minimum: bounds.minimum });
    if (bounds.minimum > bounds.maximum) return t("secrets.dynamic.lifetimeConflict");
    if (bounds.minimum === bounds.maximum) return t("secrets.dynamic.lifetimeExact", { seconds: bounds.minimum });
    return t("secrets.dynamic.lifetimeRange", bounds);
  }

  const schema = useMemo(
    () =>
      z
        .object({
          provider: z.string().trim().min(1, t("secrets.dynamic.required")),
          role: z.string().trim().min(1, t("secrets.dynamic.required")),
          ttlSeconds: z.number().int().positive(t("secrets.dynamic.ttlError")),
        })
        .superRefine((request, ctx) => {
          const source = catalog?.configured_providers.find((p) => p.id === request.provider);
          if (source && !validLifetime(source, request.ttlSeconds)) {
            ctx.addIssue({ code: "custom", path: ["ttlSeconds"], message: t("secrets.dynamic.lifetimeInvalid") });
          }
        }),
    [catalog, t],
  );
  const {
    control,
    register,
    handleSubmit,
    reset,
    setValue,
    formState: { errors },
  } = useForm<DynamicLeaseForm>({
    resolver: zodResolver(schema),
    mode: "onTouched",
    defaultValues: { provider: "", role: "", ttlSeconds: 900 },
  });
  const providerID = useWatch({ control, name: "provider" });
  const role = useWatch({ control, name: "role" });
  const ttlSeconds = useWatch({ control, name: "ttlSeconds" });
  const selectedProvider = catalog?.configured_providers.find((provider) => provider.id === providerID) ?? null;
  const selectedSetup = catalog?.supported_providers.find((provider) => provider.type === selectedProvider?.type) ?? null;

  useEffect(() => {
    if (!catalog || catalog.configured_providers.length === 0 || providerID) return;
    const provider = catalog.configured_providers[0];
    const timing = defaultLeaseTiming(provider);
    setValue("provider", provider.id, { shouldValidate: true });
    setValue("role", provider.allowed_roles[0] ?? "", { shouldValidate: true });
    setValue("ttlSeconds", timing.ttl, { shouldValidate: true });
    setExtendSeconds(String(timing.renewal));
  }, [catalog, providerID, setValue]);

  function invalidateReview() {
    setPendingID("");
    setReview(null);
    setIssueKey(null);
    setRetryable(false);
    setReceipt(null);
    setCredential(null);
    setError(null);
    setStep(0);
  }

  function selectProvider(id: string) {
    const next = catalog?.configured_providers.find((provider) => provider.id === id);
    const timing = next ? defaultLeaseTiming(next) : null;
    invalidateReview();
    setValue("provider", id, { shouldDirty: true, shouldValidate: true });
    setValue("role", next?.allowed_roles[0] ?? "", { shouldDirty: true, shouldValidate: true });
    if (timing) {
      setValue("ttlSeconds", timing.ttl, { shouldDirty: true, shouldValidate: true });
      setExtendSeconds(String(timing.renewal));
    }
  }

  async function reviewPlan(values: DynamicLeaseForm) {
    setReviewBusy(true);
    setError(null);
    setRetryable(false);
    setReceipt(null);
    setCredential(null);
    const request: DynamicLeaseRequest = {
      provider: values.provider.trim(),
      role: values.role.trim(),
      ttl_seconds: values.ttlSeconds,
    };
    try {
      const plan = await api.previewDynamicLease(request);
      if (!plan.effect_free || plan.preview_writes.length > 0 || plan.preview_external_effects.length > 0) {
        throw new Error(t("secrets.dynamic.previewNotEffectFree"));
      }
      if (!plan.ready || plan.blockers.length > 0) throw new Error(plan.blockers.join(" ") || t("secrets.dynamic.previewBlocked"));
      setReview({ requestKey: requestKey(request), plan });
      setIssueKey(newDynamicLeaseIdempotencyKey());
      setStep(1);
    } catch (failure) {
      setReview(null);
      setIssueKey(null);
      setError(apiProblemMessage(failure, t("secrets.dynamic.previewFailed")));
    } finally {
      setReviewBusy(false);
    }
  }

  async function issueReviewed() {
    if (!review?.plan.ready || !issueKey) {
      setError(t("secrets.dynamic.reviewRequired"));
      return;
    }
    setIssueBusy(true);
    setError(null);
    const plan = review.plan;
    try {
      const issued = await api.issueDynamicLease(
        {
          provider: plan.provider_id,
          role: plan.role,
          ttl_seconds: plan.effective_ttl_seconds,
          preview_fingerprint: plan.request_fingerprint,
        },
        issueKey,
      );
      setPendingID("");
      setReceipt(leaseMetadataOnly(issued));
      setCredential(issued.credential ? { leaseID: issued.id, value: issued.credential } : null);
      setRetryable(false);
      setStep(2);
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 409) {
        setPendingID("");
        setReview(null);
        setIssueKey(null);
        setRetryable(false);
        setStep(0);
        setError(t("secrets.dynamic.reviewStale"));
      } else {
        setPendingID(pendingLeaseID(failure) || (retryable ? pendingID : ""));
        setRetryable(!(failure instanceof ApiError) || failure.status >= 500);
        setError(apiProblemMessage(failure, t("secrets.dynamic.issueFailed")));
      }
    } finally {
      setIssueBusy(false);
    }
  }

  async function renewLease() {
    if (!lease || !metadata.active) return;
    const extend = Number(extendSeconds);
    const headroom = metadata.headroom;
    if (!Number.isSafeInteger(extend) || extend <= 0 || extend > headroom) {
      setError(t("secrets.dynamic.extendError"));
      return;
    }
    setLifecycleBusy("renew");
    setError(null);
    try {
      const renewed = await api.renewDynamicLease(lease.id, { extend_seconds: extend });
      if (renewed.id !== lease.id) {
        // Kubernetes tokens and AWS STS sessions cannot be extended. The server
        // creates a replacement lease and closes the predecessor first.
        if (renewed.provider !== lease.provider || renewed.role !== lease.role || !renewed.credential) {
          throw new Error(t("secrets.dynamic.metadataMismatch"));
        }
        setReceipt(leaseMetadataOnly(renewed));
        setCredential({ leaseID: renewed.id, value: renewed.credential });
      } else {
        await metadata.acceptMutation(renewed);
      }
    } catch (failure) {
      setError(apiProblemMessage(failure, t("secrets.dynamic.renewFailed")));
    } finally {
      setLifecycleBusy(null);
    }
  }

  async function revokeLease() {
    if (!lease) return;
    setLifecycleBusy("revoke");
    setError(null);
    setCredential(null);
    try {
      await metadata.acceptMutation(await api.revokeDynamicLease(lease.id));
    } catch (failure) {
      setError(apiProblemMessage(failure, t("secrets.dynamic.revokeFailed")));
    } finally {
      setLifecycleBusy(null);
    }
  }

  function startAgain() {
    const firstProvider = catalog?.configured_providers[0];
    const timing = firstProvider ? defaultLeaseTiming(firstProvider) : { ttl: 900, renewal: 300 };
    reset({
      provider: firstProvider?.id ?? "",
      role: firstProvider?.allowed_roles[0] ?? "",
      ttlSeconds: timing.ttl,
    });
    invalidateReview();
    setExtendSeconds(String(timing.renewal));
  }

  if (catalogQuery.loading) return <LoadingState>{t("secrets.dynamic.loading")}</LoadingState>;
  if (catalogQuery.error || !catalog) {
    return <ErrorState title={t("secrets.dynamic.catalogFailed")}>{catalogQuery.error ?? t("secrets.dynamic.catalogMissing")}</ErrorState>;
  }

  const configured = catalog.configured_providers;
  const currentRequest: DynamicLeaseRequest = { provider: providerID ?? "", role: role ?? "", ttl_seconds: Number(ttlSeconds) || 0 };
  const currentReview = review?.requestKey === requestKey(currentRequest) ? review.plan : null;
  const bounds = selectedProvider ? leaseBounds(selectedProvider) : null;
  const lifetimeHelp = [
    selectedProvider && describeLifetime(selectedProvider),
    bounds && bounds.maximum > 0 && Number(ttlSeconds) === bounds.maximum && t("secrets.dynamic.fullLifetime"),
    t("secrets.dynamic.ttlHelp"),
  ]
    .filter(Boolean)
    .join(" ");
  const configureReady = Boolean(selectedProvider?.ready && role && validLifetime(selectedProvider, Number(ttlSeconds)) && previewRunnable && !loadBlocked);
  const renewalHeadroom = metadata.headroom;
  const renewalSeconds = Number(extendSeconds);
  const renewalReady = Number.isSafeInteger(renewalSeconds) && renewalSeconds > 0 && renewalSeconds <= renewalHeadroom;
  const refused = step === 1 && Boolean(error) && !retryable;
  const steps = [
    {
      id: "configure",
      label: t("secrets.dynamic.configureStep"),
      description: t("secrets.dynamic.configureStepHelp"),
      progressState: configureReady ? ("done" as const) : ("pending" as const),
    },
    {
      id: "review",
      label: t("secrets.dynamic.reviewStep"),
      description: t("secrets.dynamic.reviewStepHelp"),
      progressState: refused
        ? ("blocked" as const)
        : retryable || issueBusy
          ? ("pending" as const)
          : currentReview?.ready
            ? ("done" as const)
            : currentReview
              ? ("blocked" as const)
              : ("pending" as const),
    },
    {
      id: "verify",
      label: t("secrets.dynamic.verifyStep"),
      description: t("secrets.dynamic.verifyStepHelp"),
      progressState: hasRemovalReceipt(lease) && !metadata.error ? ("done" as const) : ("pending" as const),
    },
  ];

  return (
    <section aria-labelledby="dynamic-secrets-heading" className="grid gap-4">
      {setupRequest > 0 && (
        <DynamicSourceSetup
          catalog={catalog}
          refreshing={catalogQuery.fetching}
          refresh={catalogQuery.refetch}
          close={closeSetup}
          request={setupRequest}
          canSelect={previewRunnable && issueRunnable && !loadBlocked && step === 0 && !reviewBusy && !issueBusy && !pendingID && !retryable && !receipt}
          select={(id) => {
            selectProvider(id);
            closeSetup();
            document.getElementById("dynamic-secrets-heading")?.focus();
          }}
        />
      )}
      <div>
        <h2 id="dynamic-secrets-heading" tabIndex={-1} className="scroll-mt-24 text-title font-semibold">
          {t("secrets.dynamic.title")}
        </h2>
        <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{t("secrets.dynamic.answer")}</p>
      </div>

      <LeaseRequestHistory
        key={retryable ? "interrupted" : "normal"}
        interrupted={retryable}
        requestID={pendingID}
        disabled={reviewBusy || issueBusy || lifecycleBusy !== null}
        onInspect={(result) => {
          invalidateReview();
          setReceipt(result);
          setStep(2);
        }}
      />
      {configured.length === 0 ? (
        <UnavailableState title={t("secrets.dynamic.setupNeeded")}>
          <ul className="list-disc space-y-1 ps-5">
            {catalog.blockers.map((blocker) => (
              <li key={blocker}>{blocker}</li>
            ))}
          </ul>
        </UnavailableState>
      ) : null}

      {!previewRunnable || !issueRunnable ? (
        <UnavailableState title={t("secrets.dynamic.permissionBlocked")}>
          {previewAction.unavailable?.detail ?? issueAction.unavailable?.detail ?? t("secrets.dynamic.permissionHelp")}
        </UnavailableState>
      ) : null}

      <StepShell
        steps={steps}
        currentIndex={step}
        nextDisabled={!configureReady || reviewBusy || configured.length === 0}
        nextLabel={reviewBusy ? t("secrets.dynamic.reviewing") : t("secrets.dynamic.reviewAction")}
        onNext={step === 0 ? () => void handleSubmit(reviewPlan)() : undefined}
        onPrevious={step > 0 && !issueBusy && !retryable && review ? () => setStep(step - 1) : undefined}
        progressLabel={t("secrets.dynamic.progress")}
      >
        {step === 0 ? (
          <div className="grid gap-4">
            <div className="grid gap-4 md:grid-cols-3">
              <Field label={t("secrets.dynamic.provider")} description={t("secrets.dynamic.providerHelp")} error={errors.provider?.message} required>
                {(field) => (
                  <Select {...field} {...register("provider")} value={providerID ?? ""} onChange={(event) => selectProvider(event.target.value)} required>
                    <option value="">{t("secrets.dynamic.chooseProvider")}</option>
                    {configured.map((provider) => (
                      <option key={provider.id} value={provider.id}>
                        {provider.id} — {provider.label}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
              <Field label={t("secrets.dynamic.role")} description={t("secrets.dynamic.roleHelp")} error={errors.role?.message} required>
                {(field) => (
                  <Select {...field} {...register("role", { onChange: invalidateReview })} value={role ?? ""} disabled={!selectedProvider} required>
                    <option value="">{t("secrets.dynamic.chooseRole")}</option>
                    {selectedProvider?.allowed_roles.map((allowedRole) => (
                      <option key={allowedRole} value={allowedRole}>
                        {allowedRole}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
              <Field label={t("secrets.dynamic.ttl")} description={lifetimeHelp} error={errors.ttlSeconds?.message} required>
                {(field) => (
                  <Input
                    {...field}
                    {...register("ttlSeconds", { valueAsNumber: true, onChange: invalidateReview })}
                    type="number"
                    min={bounds?.minimum ?? 1}
                    max={bounds?.maximum || undefined}
                    step="1"
                    required
                  />
                )}
              </Field>
            </div>

            <div className="grid gap-3 lg:grid-cols-2">
              <Card>
                <CardHeader>
                  <CardTitle>
                    {selectedProvider ? t("secrets.dynamic.configured", { provider: selectedProvider.id }) : t("secrets.dynamic.notSelected")}
                  </CardTitle>
                </CardHeader>
                <CardContent className="space-y-2 text-sm text-muted-foreground">
                  <p>{catalog.secret_data_handling}</p>
                  {selectedProvider ? (
                    <dl className="grid gap-2 sm:grid-cols-2">
                      <div>
                        <dt>{t("secrets.dynamic.backendType")}</dt>
                        <dd className="font-medium text-foreground">{selectedProvider.label}</dd>
                      </div>
                      <div>
                        <dt>{t("secrets.dynamic.maxTTL")}</dt>
                        <dd className="font-mono text-foreground">{selectedProvider.maximum_ttl_seconds}s</dd>
                      </div>
                      {selectedProvider.revocation ? (
                        <div className="sm:col-span-2">
                          <dt>{t("secrets.dynamic.revocation")}</dt>
                          <dd className="text-foreground">{t(revocationMessages[selectedProvider.revocation])}</dd>
                        </div>
                      ) : null}
                      {selectedProvider.backend_expiry === "directory" ? (
                        <div className="sm:col-span-2">
                          <dt>{t("secrets.dynamic.backendExpiry")}</dt>
                          <dd className="text-foreground">{t("secrets.dynamic.backendExpiryDirectory")}</dd>
                        </div>
                      ) : null}
                      {selectedProvider.client_auth ? (
                        <div className="sm:col-span-2">
                          <dt>{t("secrets.dynamic.clientAuth")}</dt>
                          <dd className="text-foreground">
                            {t(
                              selectedProvider.client_auth === "private_key_jwt"
                                ? "secrets.dynamic.clientAuthPrivateKeyJWT"
                                : "secrets.dynamic.clientAuthSecretBasic",
                            )}
                          </dd>
                        </div>
                      ) : null}
                      {selectedProvider.refresh_token_roles?.length ? (
                        <div className="sm:col-span-2">
                          <dt>{t("secrets.dynamic.refreshTokenRoles")}</dt>
                          <dd className="text-foreground">
                            {t("secrets.dynamic.refreshTokenRolesValue", { roles: selectedProvider.refresh_token_roles.join(", ") })}
                          </dd>
                        </div>
                      ) : null}
                    </dl>
                  ) : null}
                </CardContent>
              </Card>
              {selectedProvider?.type === "totp" ? <TOTPSeedReplacePanel provider={selectedProvider.id} /> : null}
              <Card>
                <CardHeader>
                  <CardTitle>{selectedSetup?.label ?? t("secrets.dynamic.requirements")}</CardTitle>
                  {selectedSetup ? <p className="text-sm text-muted-foreground">{selectedSetup.purpose}</p> : null}
                </CardHeader>
                <CardContent>
                  <RequirementList provider={selectedSetup} />
                </CardContent>
              </Card>
            </div>

            <details>
              <summary className="cursor-pointer text-sm font-medium text-primary">
                {t("secrets.dynamic.allSetups", { count: catalog.supported_providers.length })}
              </summary>
              <div className="mt-3 grid gap-3 md:grid-cols-2">
                {catalog.supported_providers.map((provider) => (
                  <Card key={provider.type}>
                    <CardHeader>
                      <CardTitle>{provider.label}</CardTitle>
                      <p className="text-sm text-muted-foreground">{provider.purpose}</p>
                    </CardHeader>
                    <CardContent>
                      <RequirementList provider={provider} requiredOnly />
                    </CardContent>
                  </Card>
                ))}
              </div>
            </details>
          </div>
        ) : null}

        {step === 1 && currentReview ? (
          <div className="grid gap-5">
            {issueBusy || retryable || refused ? (
              <div role="status" className="grid gap-2">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <h3 className="font-semibold">
                    {issueBusy
                      ? t("secrets.dynamic.submitting")
                      : refused
                        ? t("secrets.dynamic.refused")
                        : pendingID
                          ? t("secrets.dynamic.savedTitle")
                          : t("secrets.dynamic.unknownTitle")}
                  </h3>
                  {refused ? (
                    <StatusBadge value="blocked" tone="warning" label={t("secrets.dynamic.stopped")} />
                  ) : (
                    <StatusBadge value="pending" tone="warning" label={t("secrets.dynamic.awaiting")} />
                  )}
                </div>
                <p className="text-sm text-muted-foreground">
                  {issueBusy ? t("secrets.dynamic.waitHelp") : refused ? t("secrets.dynamic.refusedHelp") : t("secrets.dynamic.retryHelp")}
                </p>
                {pendingID && <p className="break-words text-sm">{t("secrets.dynamic.requestNumber", { id: pendingID })}</p>}
              </div>
            ) : (
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <h3 className="font-semibold">{t("secrets.dynamic.readyTitle")}</h3>
                  <p className="mt-1 text-sm text-muted-foreground">{t("secrets.dynamic.noPreviewEffects")}</p>
                </div>
                <StatusBadge value="ready" label={t("secrets.dynamic.ready")} tone="success" />
              </div>
            )}
            <dl className="grid gap-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
              <ReviewFact label={t("secrets.dynamic.provider")} value={`${currentReview.provider_id} — ${currentReview.provider_label}`} />
              <ReviewFact label={t("secrets.dynamic.role")} value={currentReview.role} />
              <ReviewFact label={t("secrets.dynamic.effectiveTTL")} value={`${currentReview.effective_ttl_seconds}s`} mono />
              <ReviewFact label={t("secrets.dynamic.permission")} value={currentReview.required_permission} mono />
            </dl>
            {!issueBusy && !retryable && !refused && (
              <>
                <div className="grid gap-4 md:grid-cols-3">
                  <PlanList title={t("secrets.dynamic.effects")} items={[...currentReview.execute_writes, ...currentReview.execute_external_effects]} />
                  <PlanList title={t("secrets.dynamic.recovery")} items={currentReview.recovery_steps} />
                  <PlanList title={t("secrets.dynamic.verification")} items={currentReview.verification_steps} />
                </div>
                <div className="rounded-control border border-border bg-muted/40 p-3 text-sm">
                  <p className="text-muted-foreground">{t("secrets.dynamic.cliParity")}</p>
                  <code className="mt-1 block break-all font-mono text-xs">{formatCommandArgv(currentReview.cli_argv)}</code>
                </div>
                <p className="text-sm text-muted-foreground">{currentReview.secret_data_handling}</p>
                <p className="break-all font-mono text-xs text-muted-foreground">
                  {t("secrets.dynamic.fingerprint")}: {currentReview.request_fingerprint}
                </p>
              </>
            )}
          </div>
        ) : null}

        {step === 2 && lease ? (
          <div className="grid gap-4">
            {!review ? <p role="status">{t("secrets.history.recovered")}</p> : null}
            <DynamicLeaseEvidence
              lease={lease}
              active={metadata.active}
              error={metadata.error}
              refresh={metadata.refresh}
              credential={metadata.active ? credential : null}
              dismiss={() => setCredential(null)}
            />
            {lease.state === "active" ? (
              <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_auto_auto] sm:items-end">
                <Field
                  label={t("secrets.dynamic.extend")}
                  description={
                    renewalHeadroom > 0 ? t("secrets.dynamic.extendAvailable", { seconds: renewalHeadroom }) : t("secrets.dynamic.extendUnavailable")
                  }
                >
                  {(field) => (
                    <Input
                      {...field}
                      type="number"
                      min="1"
                      max={renewalHeadroom || undefined}
                      disabled={renewalHeadroom <= 0}
                      step="1"
                      value={renewalHeadroom > 0 ? extendSeconds : ""}
                      onChange={(event) => setExtendSeconds(event.target.value)}
                    />
                  )}
                </Field>
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => void renewLease()}
                  disabled={lifecycleBusy !== null || !metadata.active || !renewalReady}
                  loading={lifecycleBusy === "renew"}
                >
                  <RotateCw className="h-4 w-4" aria-hidden="true" />
                  {t("secrets.dynamic.renew")}
                </Button>
                <Button
                  type="button"
                  variant="destructive-outline"
                  onClick={() => void revokeLease()}
                  disabled={lifecycleBusy !== null || lease.revocation_status === "completed" || lease.revocation_status === "pending"}
                  loading={lifecycleBusy === "revoke"}
                >
                  <Trash2 className="h-4 w-4" aria-hidden="true" />
                  {t("secrets.dynamic.revoke")}
                </Button>
              </div>
            ) : null}
            {lease.state === "revoked" && lease.revocation_status === "failed" ? (
              <Button type="button" variant="outline" onClick={() => void revokeLease()} disabled={lifecycleBusy !== null} loading={lifecycleBusy === "revoke"}>
                <RotateCw className="h-4 w-4" aria-hidden="true" />
                {t("secrets.dynamic.retryRemoval")}
              </Button>
            ) : null}
            <p className="text-sm text-muted-foreground">
              {t("secrets.dynamic.recoverExistingLease")}{" "}
              <a className="underline" href="/workloads">
                {t("secrets.dynamic.openLeaseLookup")}
              </a>
            </p>
            <PlanList title={t("secrets.dynamic.verification")} items={currentReview?.verification_steps ?? []} />
          </div>
        ) : null}
      </StepShell>

      {error ? <ErrorState title={t("secrets.dynamic.needsAttention")}>{error}</ErrorState> : null}
      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" variant="ghost" onClick={startAgain} disabled={reviewBusy || issueBusy || lifecycleBusy !== null}>
          {retryable ? t("secrets.history.forget") : step === 2 ? t("secrets.dynamic.startAgain") : t("secrets.dynamic.cancel")}
        </Button>
        {step === 1 && currentReview && !refused ? (
          <Button
            type="button"
            onClick={() => void issueReviewed()}
            disabled={issueBusy || !currentReview.ready || !issueRunnable || loadBlocked}
            loading={issueBusy}
          >
            <KeyRound className="h-4 w-4" aria-hidden="true" />
            {retryable ? t("secrets.dynamic.retry") : t("secrets.dynamic.issueReviewed")}
          </Button>
        ) : null}
      </div>
    </section>
  );
}

function ReviewFact({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className={mono ? "break-all font-mono text-xs" : "break-all font-medium"}>{value}</dd>
    </div>
  );
}

function PlanList({ title, items }: { title: string; items: string[] }) {
  return (
    <div>
      <h4 className="font-medium">{title}</h4>
      <ul className="mt-1 list-disc space-y-1 ps-5 text-sm text-muted-foreground">
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </div>
  );
}
