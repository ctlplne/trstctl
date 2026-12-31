import { ExternalCAStatus } from "@/components/ExternalCAStatus";
import { useExternalCAChoices } from "@/lib/useExternalCAChoices";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm, useWatch } from "react-hook-form";
import { z } from "zod";
import { FoundCertificateNote } from "@/components/certs/FoundCertificateNote";
import { ErrorState, LoadingState } from "@/components/StatePrimitives";
import { StepShell, type CarouselStep } from "@/components/wizard/StepShell";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { ApiError, api } from "@/lib/api";
import { useApiQuery } from "@/lib/query";
import type {
  DeploymentTarget,
  EndpointBinding,
  EndpointBindingPreview,
  EndpointBindingPlanRequest,
  EndpointRecoveryReadiness,
  Identity,
} from "@/lib/api-types.gen";
import { DestinationCertificateQuestion } from "@/components/certs/DestinationCertificateQuestion";
import { EndpointRecoveryReadinessPanel } from "./EndpointRecoveryReadinessPanel";
import { useTranslation } from "@/i18n/I18nProvider";

import { newIdempotencyKey } from "@/lib/apiTransport";
import { useAuth } from "@/auth/AuthProvider";
import { useLifetimeText } from "@/components/issuance/Lifetime";
import { lifecycleApproval } from "@/lib/lifecycleCommand";
import { findPendingBinding, forgetPendingBinding, pendingScope, rememberPendingBinding } from "@/lib/pendingEndpointBindings";
import type { EndpointBindingDefaults } from "@/lib/endpointBindingDefaults";

import { decodeIssuer, encodeIssuer, endpointIssuers, sourceLabel } from "@/lib/endpointIssuers";

const approvalWatchMs = 10_000;

type FormValues = {
  mode: "enroll" | "replace" | "pool";
  source_id: string;
  target_id: string;
  owner_id: string;
  identity_name: string;
  /** The wildcard name whose reach the person accepted. */
  wildcard_accepted: string;
  reason: string;
  issuer_key: string;
  profile_name: string;
  subject_key_algorithm: "" | "ECDSA-P256" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";
};

const isWildcard = (name: string) => name.startsWith("*.");

/** The wildcard that covers a host name, when the domain under it has at least two labels. */
function wildcardFor(host: string): string {
  const labels = host.split(".");
  return labels.length > 2 && !isWildcard(host) ? ["*", ...labels.slice(1)].join(".") : "";
}

/** A listener checked under one host name proves that name, or a wildcard one label above it. */
function nameCovers(name: string, host: string): boolean {
  return name === host || (isWildcard(name) && wildcardFor(host) === name);
}

function bindingPlan(values: FormValues, issuer: EndpointBindingPlanRequest["issuer"], confirmed = ""): EndpointBindingPlanRequest {
  return {
    ...(confirmed ? { confirmed_certificate_sha256: confirmed } : {}),
    ...(values.mode === "pool" ? { pool_identity_id: values.source_id } : values.mode === "replace" ? { replace_identity_id: values.source_id } : {}),
    owner_id: values.owner_id.trim(),
    identity_name: values.identity_name.trim(),
    ...(isWildcard(values.identity_name.trim()) && values.wildcard_accepted === values.identity_name.trim()
      ? { wildcard_blast_radius_acknowledged: true }
      : {}),
    target_id: values.target_id,
    reason: values.reason.trim(),
    issuer,
    ...(values.profile_name ? { profile_name: values.profile_name.trim() } : {}),
    ...(values.subject_key_algorithm ? { subject_key_algorithm: values.subject_key_algorithm } : {}),
  };
}

export function EndpointBindingWorkflow({
  targets,
  identities: loadedIdentities,
  defaults,
  onComplete,
  onTargetEnabled,
}: {
  targets: DeploymentTarget[];
  identities: Identity[];
  defaults?: EndpointBindingDefaults;
  onComplete: (binding: EndpointBinding, reason: string) => Promise<void> | void;
  /** Reloads the destinations after one was enabled here. */
  onTargetEnabled?: () => Promise<void> | void;
}) {
  const { t } = useTranslation();
  const scope = pendingScope(useAuth().user);
  const lifetimeText = useLifetimeText();
  // The identity that a link asks to replace need not be on the page that is loaded.
  const replacedID = defaults?.replace_identity_id ?? "";
  const replaced = useApiQuery(["endpoint-binding-replaced", replacedID], () => api.getIdentity(replacedID), { retry: false, enabled: replacedID !== "" }).data;
  const replacedTargetID = typeof replaced?.attributes?.deployment_target_id === "string" ? replaced.attributes.deployment_target_id : "";
  const identities = useMemo(
    () => (replaced && !loadedIdentities.some((identity) => identity.id === replaced.id) ? [...loadedIdentities, replaced] : loadedIdentities),
    [loadedIdentities, replaced],
  );
  const profiles = useApiQuery(["endpoint-binding-profiles"], () => api.profiles(), { retry: false });
  const [step, setStep] = useState(0);
  const ownerQuery = useApiQuery(["endpoint-binding-owners"], ({ signal }) => api.owners({ signal }), { retry: false, gcTime: 0 });
  const external = useExternalCAChoices(["endpoint-binding"]);
  const privateQuery = useApiQuery(["endpoint-binding-private-cas"], ({ signal }) => api.caAuthorities({ signal }), { retry: false, gcTime: 0 });
  const loading = ownerQuery.loading || privateQuery.loading;
  const rosterError = ownerQuery.error;
  const issuerWarning = privateQuery.error ? t("connectors.binding.privateUnavailable") : null;
  const owners = ownerQuery.data;
  const [preview, setPreview] = useState<EndpointBindingPreview | null>(null);
  // The answer about a certificate that the scan saw, as the SHA-256 of that certificate.
  const [confirmed, setConfirmed] = useState("");
  const [recovery, setRecovery] = useState<EndpointRecoveryReadiness | null>(null);
  const [busy, setBusy] = useState<"preview" | "execute" | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [requestKey, setRequestKey] = useState<string | null>(null);
  const [attempted, setAttempted] = useState(false);
  const [approvalPending, setApprovalPending] = useState(false);
  const asking = useRef(false);
  // The request that this plan already made before: its key and the fingerprint it was reviewed under.
  const [resumed, setResumed] = useState<{ key: string; fingerprint: string } | null>(null);
  const [completed, setCompleted] = useState<EndpointBinding | null>(null);
  const [latestPoolSource, setLatestPoolSource] = useState<Identity | null>(null);
  const [enabling, setEnabling] = useState("");
  const disabledTargets = onTargetEnabled ? targets.filter((target) => !target.enabled) : [];
  async function enableTarget(target: DeploymentTarget) {
    setEnabling(target.id);
    setActionError(null);
    try {
      await api.updateConnectorTarget(target.id, {
        name: target.name,
        connector: target.connector,
        config: target.config ?? {},
        enabled: true,
        edit_revision: target.edit_revision,
      });
      await onTargetEnabled?.();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setEnabling("");
    }
  }

  const schema = useMemo(
    () =>
      z
        .object({
          mode: z.enum(["enroll", "replace", "pool"]),
          source_id: z.string().trim(),
          target_id: z.string().trim().min(1, t("connectors.binding.required")),
          owner_id: z.string().trim().min(1, t("connectors.binding.required")),
          identity_name: z.string().trim().min(1, t("connectors.binding.required")),
          wildcard_accepted: z.string(),
          reason: z.string().trim().min(1, t("connectors.binding.required")),
          issuer_key: z.string().trim().min(1, t("connectors.binding.issuerRequired")),
          profile_name: z.string().trim(),
          subject_key_algorithm: z.enum(["", "ECDSA-P256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]),
        })
        .superRefine((values, context) => {
          if (values.mode !== "enroll" && !values.source_id) {
            context.addIssue({
              code: z.ZodIssueCode.custom,
              path: ["source_id"],
              message: t(values.mode === "pool" ? "connectors.binding.selectFirst" : "connectors.binding.originalRequired"),
            });
          }
        }),
    [t],
  );
  const {
    control,
    register,
    trigger,
    reset,
    getValues,
    setValue,
    formState: { errors },
  } = useForm<FormValues>({
    resolver: zodResolver(schema),
    mode: "onTouched",
    defaultValues: {
      mode: "enroll",
      source_id: "",
      target_id: "",
      owner_id: "",
      identity_name: "",
      wildcard_accepted: "",
      reason: "",
      issuer_key: "",
      profile_name: "",
      subject_key_algorithm: "",
    },
  });
  const issuerKey = useWatch({ control, name: "issuer_key" });
  const targetID = useWatch({ control, name: "target_id" });
  const mode = useWatch({ control, name: "mode" });
  const originalID = useWatch({ control, name: "source_id" });
  const identityName = useWatch({ control, name: "identity_name" }).trim();
  const wildcardAccepted = useWatch({ control, name: "wildcard_accepted" });

  const issuerOptions = useMemo(
    () => endpointIssuers(external.items, privateQuery.error ? [] : (privateQuery.data?.items ?? [])),
    [external.items, privateQuery.data, privateQuery.error],
  );
  // Reused defaults (A244) apply once, when the roster that offers each value
  // has loaded; a value no longer offered stays unselected.
  const appliedRosterDefaults = useRef(false);
  useEffect(() => {
    if (!defaults || loading || external.state === "loading" || appliedRosterDefaults.current) return;
    appliedRosterDefaults.current = true;
    if (defaults.owner_id && owners?.some((owner) => owner.id === defaults.owner_id)) setValue("owner_id", defaults.owner_id, { shouldDirty: true });
    if (defaults.target_id && !defaults.replace_identity_id && targets.some((target) => target.id === defaults.target_id)) {
      setValue("target_id", defaults.target_id, { shouldDirty: true });
      if (defaults.identity_name && !defaults.certificate_id) {
        setValue("reason", t("connectors.binding.continuePurpose", { name: defaults.identity_name }), { shouldDirty: true });
      }
    }
    if (defaults.issuer_key && issuerOptions.some((issuer) => issuer.available && encodeIssuer(issuer) === defaults.issuer_key)) {
      setValue("issuer_key", defaults.issuer_key, { shouldDirty: true });
    }
  }, [defaults, loading, owners, issuerOptions, setValue, external.state, targets, t]);
  // A certificate that trstctl found: show what is replaced, and start from its name.
  const foundID = defaults?.certificate_id ?? "";
  const found = useApiQuery(["endpoint-binding-found", foundID], ({ signal }) => api.getCertificate(foundID, { signal }), {
    retry: false,
    enabled: foundID !== "",
  });
  const appliedName = useRef(false);
  useEffect(() => {
    if (!defaults?.identity_name || appliedName.current) return;
    appliedName.current = true;
    setValue("identity_name", defaults.identity_name, { shouldDirty: true });
    if (defaults.certificate_id) setValue("reason", t("certificates.replace.purpose", { name: defaults.identity_name }), { shouldDirty: true });
  }, [defaults, setValue, t]);
  const appliedProfileDefault = useRef(false);
  useEffect(() => {
    if (!defaults?.profile_name || !profiles.data || appliedProfileDefault.current) return;
    appliedProfileDefault.current = true;
    if (profiles.data.some((profile) => profile.active && profile.name === defaults.profile_name)) {
      setValue("profile_name", defaults.profile_name, { shouldDirty: true });
    }
  }, [defaults, profiles.data, setValue]);
  const selectedIssuer = issuerOptions.find((issuer) => issuerKey === encodeIssuer(issuer));
  const selectedTarget = targets.find((target) => target.id === targetID);
  const selectedTargetVerificationName = targetVerificationName(selectedTarget);
  const destinationIdentities = identities.filter(
    (identity) =>
      ["x509_certificate", "x509"].includes(identity.kind) &&
      identity.attributes?.deployment_target_id === targetID &&
      (!selectedTargetVerificationName || nameCovers(identity.name, selectedTargetVerificationName)),
  );
  const replacementCandidates = destinationIdentities.filter(
    (identity) => ["deployed", "renewal_failed", "revoked"].includes(identity.status) || (identity.status === "issued" && identity.installation_check),
  );
  const poolSources = identities
    .filter((identity) => identity.id !== latestPoolSource?.id)
    .concat(latestPoolSource ? [latestPoolSource] : [])
    .filter(
      ({ kind, name, status, attributes }) =>
        ["x509_certificate", "x509"].includes(kind) &&
        ["issued", "deployed"].includes(status) &&
        attributes?.deployment_target_id &&
        attributes.deployment_target_id !== targetID &&
        !attributes.endpoint_pool_identity_id &&
        (!selectedTargetVerificationName || nameCovers(name, selectedTargetVerificationName)),
    );
  const renewingIdentities = destinationIdentities.filter((identity) => identity.status === "renewing");

  const appliedReplacement = useRef(false);
  useEffect(() => {
    if (!replaced || appliedReplacement.current || !targets.some((target) => target.id === replacedTargetID)) return;
    appliedReplacement.current = true;
    setValue("target_id", replacedTargetID, { shouldDirty: true });
    setValue("mode", "replace", { shouldDirty: true });
    setValue("reason", t("connectors.binding.replacePurpose", { name: replaced.name }), { shouldDirty: true });
  }, [replaced, replacedTargetID, setValue, t, targets]);
  useEffect(() => {
    setValue("source_id", mode === "replace" && targetID !== "" && targetID === replacedTargetID ? replacedID : "");
  }, [targetID, mode, replacedID, replacedTargetID, setValue]);

  useEffect(() => {
    if (mode === "enroll" || !originalID) return;
    const original = identities.find((identity) => identity.id === originalID);
    if (!original) return;
    setValue("owner_id", original.owner_id, { shouldDirty: true });
    setValue("identity_name", original.name, { shouldDirty: true });
    if (mode === "pool") {
      const attrs = original.attributes;
      setValue("issuer_key", `${attrs?.issuing_authority_source}:${attrs?.issuing_authority_id}`);
      setValue("profile_name", String(attrs?.profile_name ?? ""));
      const algorithm = schema.shape.subject_key_algorithm.safeParse(attrs?.subject_key_algorithm ?? "");
      setValue("subject_key_algorithm", algorithm.success ? algorithm.data : "");
    }
  }, [identities, mode, originalID, setValue, schema]);

  useEffect(() => {
    if (!selectedTargetVerificationName) return;
    setValue("identity_name", selectedTargetVerificationName, { shouldDirty: true, shouldValidate: true });
  }, [selectedTargetVerificationName, setValue]);

  const wildcardName = wildcardFor(selectedTargetVerificationName);
  // An identity that was set up for the wildcard already carries the acceptance.
  const acceptedBefore =
    mode !== "enroll" && identities.find((identity) => identity.id === originalID)?.attributes?.wildcard_blast_radius_acknowledged === true;
  const asksWildcard = isWildcard(identityName) && !acceptedBefore;

  const steps: CarouselStep[] = [
    { id: "endpoint", label: t("connectors.binding.endpointStep"), description: t("connectors.binding.endpointStepHelp") },
    { id: "issuer", label: t("connectors.binding.issuerStep"), description: t("connectors.binding.issuerStepHelp") },
    { id: "review", label: t("connectors.binding.reviewStep"), description: t("connectors.binding.reviewStepHelp") },
  ];

  async function advance() {
    setActionError(null);
    if (step === 0) {
      if (!(await trigger(["target_id", "owner_id", "identity_name", "reason", "mode", "source_id"]))) return;
      if (asksWildcard && wildcardAccepted !== identityName) {
        setActionError(t("connectors.binding.wildcardRequired"));
        return;
      }
      setStep(1);
      return;
    }
    if (!(await trigger(["issuer_key", "profile_name", "subject_key_algorithm"]))) return;
    await review("");
  }

  // review asks the server about the plan, with the answer about the destination's certificate.
  async function review(answer: string) {
    setActionError(null);
    setConfirmed(answer);
    const values = getValues();
    const issuer = decodeIssuer(values.issuer_key);
    if (!issuer || !issuerOptions.some((option) => option.available && encodeIssuer(option) === values.issuer_key)) {
      setActionError(t("externalChoices.changed"));
      return;
    }
    setBusy("preview");
    try {
      const reviewed = await api.previewEndpointBinding(bindingPlan(values, issuer, answer));
      const effectFree = reviewed.effect_free && reviewed.preview_writes.length === 0 && reviewed.preview_external_effects.length === 0;
      // A210: a contained listener's replacement waits for the host's recovery check.
      if (effectFree && reviewed.recovery_readiness && reviewed.recovery_readiness.state !== "ready") {
        setRecovery(reviewed.recovery_readiness);
        return;
      }
      setRecovery(null);
      if ((!reviewed.ready && !reviewed.destination_certificate) || !effectFree) {
        throw new Error(t("connectors.binding.previewUnsafe"));
      }
      if (values.subject_key_algorithm && reviewed.subject_key_algorithm !== values.subject_key_algorithm) {
        throw new Error(t("connectors.binding.subjectAlgorithmNotReviewed"));
      }
      if (values.mode === "replace" && reviewed.replaced_identity?.id !== values.source_id) {
        throw new Error(t("connectors.binding.replacementPreviewMissing"));
      }
      if (
        values.mode === "pool" &&
        (reviewed.pool_identity_id !== values.source_id ||
          reviewed.existing_identity ||
          reviewed.replaced_identity ||
          reviewed.custody.key_origin !== "host_agent" ||
          reviewed.custody.private_key_enters_control_plane ||
          reviewed.owner_id !== values.owner_id ||
          reviewed.identity_name !== values.identity_name.trim() ||
          reviewed.target.id !== values.target_id ||
          encodeIssuer(reviewed.issuer) !== values.issuer_key)
      ) {
        throw new Error(t("connectors.binding.poolPreviewMissing"));
      }
      const earlier = findPendingBinding(scope, bindingPlan(values, issuer, answer));
      setResumed(earlier ? { key: earlier.key, fingerprint: earlier.request.preview_fingerprint } : null);
      setRequestKey(earlier?.key ?? newIdempotencyKey());
      setAttempted(Boolean(earlier));
      setApprovalPending(Boolean(earlier));
      setPreview(reviewed);
      setStep(2);
    } catch (error) {
      setActionError(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(null);
    }
  }

  // quiet is the repeated question while another person decides: it changes the page only when the answer changes.
  async function execute(quiet = false) {
    if (!preview || !requestKey || busy || asking.current) return;
    const values = getValues();
    const issuer = decodeIssuer(values.issuer_key);
    if (!issuer || !issuerOptions.some((option) => option.available && encodeIssuer(option) === values.issuer_key)) {
      setActionError(t("externalChoices.changed"));
      return;
    }
    asking.current = true;
    if (!quiet) {
      setActionError(null);
      setBusy("execute");
    }
    setAttempted(true);
    const request = { ...bindingPlan(values, issuer, confirmed), preview_fingerprint: resumed?.fingerprint ?? preview.request_fingerprint };
    try {
      const binding = await api.createEndpointBinding(request, requestKey);
      setActionError(null);
      forgetPendingBinding(scope, requestKey);
      setApprovalPending(false);
      setCompleted(binding);
      await onComplete(binding, values.reason.trim());
    } catch (error) {
      // A server that is away for a moment decides nothing: keep waiting.
      if (quiet && !(error instanceof ApiError)) return;
      setActionError(error instanceof Error ? error.message : String(error));
      if (lifecycleApproval(error)?.status === "pending") {
        // The wait belongs to the plan, not to this page: keep the key so that a page opened later finishes the same request.
        rememberPendingBinding(scope, {
          key: requestKey,
          request,
          siteName: values.identity_name.trim(),
          destinationName: targets.find((target) => target.id === values.target_id)?.name ?? "",
          savedAt: new Date().toISOString(),
        });
      }
      if (error instanceof ApiError) {
        // A conflict means the reviewed plan was refused. Keep the inputs but
        // require a fresh server preview and request key before another write.
        if (error.status === 409) {
          forgetPendingBinding(scope, requestKey);
          setResumed(null);
          setPreview(null);
          setRequestKey(null);
          setAttempted(false);
          setApprovalPending(false);
          setStep(1);
          return;
        }
        try {
          const problem = JSON.parse(error.body) as { code?: string; approval_status?: string };
          setApprovalPending(problem.code === "identity_approval_required" && problem.approval_status === "pending");
        } catch {
          setApprovalPending(false);
        }
      }
    } finally {
      asking.current = false;
      if (!quiet) setBusy(null);
    }
  }

  // While another person decides, ask again with the same request: it finishes the work once it is approved.
  const watching = step === 2 && approvalPending && !completed;
  const watchedExecute = useRef(execute);
  useEffect(() => {
    watchedExecute.current = execute;
  });
  useEffect(() => {
    if (!watching) return;
    const timer = window.setInterval(() => void watchedExecute.current(true), approvalWatchMs);
    return () => window.clearInterval(timer);
  }, [watching]);

  function previous() {
    if (step === 2) setPreview(null);
    setRecovery(null);
    setActionError(null);
    setStep((current) => Math.max(0, current - 1));
  }

  if (loading) return <LoadingState>{t("connectors.binding.loading")}</LoadingState>;
  if (rosterError) return <ErrorState title={t("connectors.binding.loadFailed")}>{rosterError}</ErrorState>;

  return (
    <div className="grid gap-3">
      <ExternalCAStatus choices={external} />
      {issuerWarning ? <p className="rounded-control border border-status-warning/30 bg-status-warning/10 px-3 py-2 text-sm">{issuerWarning}</p> : null}
      {found.data && !completed ? <FoundCertificateNote certificate={found.data} way="agent" /> : null}
      <StepShell
        steps={steps}
        currentIndex={step}
        progressLabel={t("connectors.binding.progress")}
        onPrevious={step > 0 && !completed && !approvalPending ? previous : undefined}
        onNext={step < 2 ? () => void advance() : undefined}
        nextDisabled={Boolean(busy) || !owners?.length || targets.every((target) => !target.enabled)}
        nextLabel={
          step === 0 ? t("connectors.binding.chooseIssuer") : busy === "preview" ? t("connectors.binding.previewing") : t("connectors.binding.preview")
        }
      >
        {step === 0 ? (
          <div className="grid gap-4 md:grid-cols-2">
            <Field label={t("connectors.binding.action")}>
              {(field) => (
                <Select {...field} {...register("mode")}>
                  <option value="enroll">{t("connectors.binding.enrollAction")}</option>
                  <option value="pool">{t("connectors.binding.poolAction")}</option>
                  <option value="replace">{t("connectors.binding.replaceAction")}</option>
                </Select>
              )}
            </Field>
            <Field label={t("connectors.binding.destination")} description={t("connectors.binding.destinationHelp")} error={errors.target_id?.message} required>
              {(field) => (
                <Select {...field} {...register("target_id")}>
                  <option value="">{t("connectors.binding.selectDestination")}</option>
                  {targets.map((target) => (
                    <option key={target.id} value={target.id} disabled={!target.enabled}>
                      {target.name}
                      {t("connectors.targetReadiness.optionQualifier", { value: target.connector })}
                      {target.enabled ? "" : t("connectors.targetReadiness.optionQualifier", { value: t("connectors.targetReadiness.disabledShort") })}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            {disabledTargets.length > 0 ? (
              <section aria-label={t("connectors.binding.disabledDestinations")} className="min-w-0 text-sm md:col-span-2">
                <p>{t("connectors.binding.disabledDestinationsHelp")}</p>
                <ul className="mt-2 grid gap-2">
                  {disabledTargets.map((target) => (
                    <li key={target.id} className="flex flex-wrap items-center gap-3">
                      <span className="wrap-anywhere">{target.name}</span>
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        loading={enabling === target.id}
                        disabled={enabling !== ""}
                        aria-label={t("connectors.binding.enableNamedDestination", { name: target.name })}
                        onClick={() => void enableTarget(target)}
                      >
                        {t("connectors.binding.enableDestination")}
                      </Button>
                    </li>
                  ))}
                </ul>
              </section>
            ) : null}
            {mode !== "enroll" ? (
              <Field
                label={t(mode === "pool" ? "connectors.binding.firstServer" : "connectors.binding.original")}
                description={t(mode === "pool" ? "connectors.binding.poolHelp" : "connectors.binding.originalHelp")}
                error={errors.source_id?.message}
                required
              >
                {(field) => (
                  <Select {...field} {...register("source_id")}>
                    <option value="">{t(mode === "pool" ? "connectors.binding.selectFirst" : "connectors.binding.selectOriginal")}</option>
                    {(mode === "pool" ? poolSources : replacementCandidates).map((identity) => (
                      <option key={identity.id} value={identity.id}>
                        {identity.name} — {mode === "pool" && identity.attributes?.target ? String(identity.attributes.target) + " — " : ""}
                        {identity.id}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
            ) : null}
            {mode === "replace" && renewingIdentities.length > 0 ? (
              <section aria-label={t("connectors.binding.renewingOriginals")} className="min-w-0 text-sm md:col-span-2">
                <p>{t("connectors.binding.renewingOriginalHelp")}</p>
                <ul className="mt-2 grid gap-2">
                  {renewingIdentities.map((identity) => (
                    <li key={identity.id}>
                      <Link className="text-primary underline wrap-anywhere" to={`/identities?identity=${encodeURIComponent(identity.id)}`}>
                        {t("connectors.binding.reviewRenewingOriginal", { name: identity.name, id: identity.id })}
                      </Link>
                    </li>
                  ))}
                </ul>
              </section>
            ) : null}
            <Field label={t("connectors.binding.owner")} description={t("connectors.binding.ownerHelp")} error={errors.owner_id?.message} required>
              {(field) => (
                <Select {...field} {...register("owner_id")}>
                  <option value="">{t("connectors.binding.selectOwner")}</option>
                  {owners?.map((owner) => (
                    <option key={owner.id} value={owner.id}>
                      {owner.name} — {owner.kind}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            <p className="-mt-2 text-sm">
              <Link className="font-semibold text-brand-accent underline" to={`/owners?add=team&return=${encodeURIComponent("/connectors")}`}>
                {t("connectors.binding.addOwner")}
              </Link>
            </p>
            <Field
              label={t("connectors.binding.dnsName")}
              description={
                selectedTargetVerificationName
                  ? t("connectors.binding.dnsPinnedHelp", { name: selectedTargetVerificationName })
                  : t("connectors.binding.dnsHelp")
              }
              error={errors.identity_name?.message}
              required
            >
              {(field) => <Input {...field} {...register("identity_name")} autoComplete="off" readOnly={Boolean(selectedTargetVerificationName)} />}
            </Field>
            {wildcardName && mode === "enroll" ? (
              <label className="flex items-center gap-2 text-sm">
                <Checkbox
                  checked={identityName === wildcardName}
                  onChange={(event) => setValue("identity_name", event.target.checked ? wildcardName : selectedTargetVerificationName, { shouldDirty: true })}
                />
                {t("connectors.binding.wildcardInstead", { name: wildcardName })}
              </label>
            ) : null}
            {asksWildcard ? (
              <label className="flex items-start gap-2 text-sm md:col-span-2">
                <Checkbox
                  checked={wildcardAccepted === identityName}
                  onChange={(event) => setValue("wildcard_accepted", event.target.checked ? identityName : "", { shouldDirty: true })}
                />
                {t("connectors.binding.wildcardAccept", { name: identityName, domain: identityName.slice(2) })}
              </label>
            ) : null}
            <Field
              label={t("connectors.targetReadiness.enrollmentReason")}
              description={t("connectors.binding.reasonHelp")}
              error={errors.reason?.message}
              required
            >
              {(field) => <Input {...field} {...register("reason")} autoComplete="off" />}
            </Field>
          </div>
        ) : null}

        {step === 1 ? (
          <div className="grid gap-4">
            <Field label={t("connectors.binding.profile")} description={t("connectors.binding.profileChoiceHelp")} error={errors.profile_name?.message}>
              {(field) => (
                <Select {...field} {...register("profile_name")} disabled={profiles.loading || Boolean(profiles.error)}>
                  <option value="">{t("connectors.binding.keepProfile")}</option>
                  {(profiles.data ?? [])
                    .filter((profile) => profile.active)
                    .map((profile) => (
                      <option key={profile.id} value={profile.name}>
                        {t("connectors.binding.profileVersion", { name: profile.name, version: profile.version })}
                      </option>
                    ))}
                </Select>
              )}
            </Field>
            <Field
              label={t("connectors.binding.subjectAlgorithm")}
              description={t("connectors.binding.subjectAlgorithmHelp")}
              error={errors.subject_key_algorithm?.message}
            >
              {(field) => (
                <Select {...field} {...register("subject_key_algorithm")}>
                  <option value="">{t("connectors.binding.keepSubjectAlgorithm")}</option>
                  {["ECDSA-P256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"].map((algorithm) => (
                    <option key={algorithm} value={algorithm}>
                      {algorithm}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            {profiles.loading ? <LoadingState>{t("connectors.binding.profilesLoading")}</LoadingState> : null}
            {profiles.error ? (
              <ErrorState title={t("connectors.binding.profilesUnavailable")}>
                <p>{profiles.error}</p>
                <p>{t("connectors.binding.profileFallbackHelp")}</p>
              </ErrorState>
            ) : null}
            <div className="flex flex-wrap items-center gap-3">
              <Button type="button" variant="outline" onClick={profiles.refetch} disabled={profiles.fetching}>
                {t("connectors.binding.reloadProfiles")}
              </Button>
              <Link className="text-sm font-medium text-primary underline" to="/profiles" target="_blank" rel="noopener noreferrer">
                {t("connectors.binding.manageProfiles")}
              </Link>
            </div>
            <p className="max-w-3xl text-sm text-muted-foreground">{t("connectors.binding.caAgnostic")}</p>
            <Field label={t("connectors.binding.issuer")} description={t("connectors.binding.issuerHelp")} error={errors.issuer_key?.message} required>
              {(field) => (
                <Select {...field} {...register("issuer_key")}>
                  <option value="">{t("connectors.binding.selectIssuer")}</option>
                  {issuerOptions.map((issuer) => (
                    <option key={encodeIssuer(issuer)} value={encodeIssuer(issuer)} disabled={!issuer.available}>
                      {sourceLabel(issuer.source, t)}: {issuer.name ?? issuer.id} — {issuer.availability ?? t("connectors.binding.statusUnknown")}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            {selectedIssuer ? (
              <dl className="grid gap-3 rounded-control border border-border bg-muted/30 p-4 text-sm sm:grid-cols-3">
                <Fact label={t("connectors.binding.caSource")} value={sourceLabel(selectedIssuer.source, t)} />
                <Fact label={t("connectors.binding.caName")} value={selectedIssuer.name ?? selectedIssuer.id} />
                <Fact label={t("connectors.binding.caState")} value={selectedIssuer.availability ?? t("connectors.binding.statusUnknown")} />
              </dl>
            ) : (
              <p className="rounded-control border border-border p-3 text-sm text-muted-foreground">{t("connectors.binding.noIssuerDefault")}</p>
            )}
            {recovery ? <EndpointRecoveryReadinessPanel readiness={recovery} targetId={targetID} identityId={originalID} /> : null}
          </div>
        ) : null}

        {step === 2 && preview ? (
          <div className="grid gap-4">
            <div
              className={
                attempted && !completed
                  ? "rounded-control border border-status-warning/30 bg-status-warning/10 p-4"
                  : "rounded-control border border-status-success/30 bg-status-success/10 p-4"
              }
            >
              <h3 className="font-semibold">
                {t(
                  completed
                    ? "connectors.binding.authorized"
                    : approvalPending
                      ? "connectors.binding.waitingApproval"
                      : attempted
                        ? "connectors.binding.awaitingCompletion"
                        : "connectors.binding.previewReady",
                )}
              </h3>
              {completed || approvalPending || !attempted ? (
                <p className="mt-1 text-sm text-muted-foreground">
                  {t(
                    completed
                      ? "connectors.binding.authorizedHelp"
                      : resumed
                        ? "connectors.binding.resumedHelp"
                        : approvalPending
                          ? "connectors.binding.retryHelp"
                          : "connectors.binding.zeroEffect",
                  )}
                </p>
              ) : null}
            </div>
            {preview.destination_certificate && !completed && !attempted ? (
              <DestinationCertificateQuestion
                certificate={preview.destination_certificate}
                checked={preview.destination_certificate.confirmed}
                disabled={Boolean(busy)}
                onChange={(yours) => void review(yours ? (preview.destination_certificate?.certificate_sha256 ?? "") : "")}
              />
            ) : null}
            <dl className="grid gap-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
              <Fact label={t("connectors.binding.destination")} value={`${preview.target.name} — ${preview.target.connector}`} />
              <Fact label={t("connectors.binding.issuer")} value={`${sourceLabel(preview.issuer.source, t)}: ${preview.issuer.name ?? preview.issuer.id}`} />
              <Fact label={t("connectors.binding.keyCustody")} value={preview.custody.key_origin} />
              <Fact label={t("connectors.binding.subjectAlgorithm")} value={preview.subject_key_algorithm ?? t("connectors.binding.keepSubjectAlgorithm")} />
              <Fact label={t("connectors.binding.owner")} value={owners?.find((owner) => owner.id === preview.owner_id)?.name ?? preview.owner_id} />
            </dl>
            {preview.issuance ? (
              <dl className="grid gap-3 text-sm sm:grid-cols-2">
                <Fact
                  label={t("connectors.binding.profile")}
                  value={
                    preview.issuance.profile_name
                      ? t("connectors.binding.profileVersion", { name: preview.issuance.profile_name, version: preview.issuance.profile_version ?? 0 })
                      : t("connectors.binding.defaultProfile")
                  }
                />
                <Fact label={t("connectors.binding.validity")} value={lifetimeText(preview.issuance.effective_ttl_seconds)} />
              </dl>
            ) : null}
            {preview.approval_required && !completed ? <p className="text-sm text-muted-foreground">{t("connectors.binding.approvalHelp")}</p> : null}
            {attempted && !completed ? (
              <div className="grid gap-2 text-sm">
                {approvalPending ? (
                  <>
                    <p>{t("connectors.binding.retryHelp")}</p>
                    <Link className="font-medium text-primary underline" to="/approvals?status=pending" target="_blank" rel="noopener noreferrer">
                      {t("connectors.binding.openApprovals")}
                    </Link>
                  </>
                ) : null}
                <Fact label={t("connectors.binding.requestKey")} value={requestKey ?? ""} mono />
              </div>
            ) : null}
            <p className="text-sm text-muted-foreground">{preview.custody.detail}</p>
            {preview.recovery_readiness ? (
              <EndpointRecoveryReadinessPanel readiness={preview.recovery_readiness} targetId={targetID} identityId={originalID} />
            ) : null}
            {preview.pool_identity_id ? <Fact label={t("connectors.binding.firstServer")} value={preview.pool_identity_id} /> : null}
            {preview.replaced_identity ? (
              <Fact label={t("connectors.binding.original")} value={`${preview.replaced_identity.name} — ${preview.replaced_identity.id}`} />
            ) : null}
            {!completed && !attempted && <ReviewList title={t("connectors.binding.changes")} items={preview.changes} />}
            {!completed && <ReviewList title={t("connectors.binding.queuedEffects")} items={preview.queued_lifecycle_intents} mono />}
            <ReviewList title={t("connectors.binding.recovery")} items={preview.recovery_steps} />
            <ReviewList title={t("connectors.binding.verification")} items={preview.verification_steps} />
            <details className="rounded-control border border-border p-3 text-sm">
              <summary className="cursor-pointer font-medium">{t("connectors.binding.exactContract")}</summary>
              <dl className="mt-3 grid gap-2">
                <Fact label={t("connectors.binding.fingerprint")} value={preview.request_fingerprint} mono />
                <Fact label={t("connectors.binding.targetRevision")} value={preview.target.revision ?? t("connectors.binding.inlineTarget")} mono />
                <Fact label={t("connectors.binding.previewWrites")} value={String(preview.preview_writes.length)} />
                <Fact label={t("connectors.binding.previewCalls")} value={String(preview.preview_external_effects.length)} />
              </dl>
            </details>
            {completed ? (
              <div className="grid gap-3 rounded-control border border-border p-3 text-sm">
                <p role="status" className="font-medium">
                  {completed.replaced_identity_id
                    ? t("connectors.binding.replacementQueued", { name: completed.identity.name, id: completed.replaced_identity_id })
                    : t("connectors.binding.queued", { name: completed.identity.name })}
                </p>
                <div className="flex flex-wrap gap-3">
                  <Link className="font-medium text-primary underline" to={`/identities?identity=${encodeURIComponent(completed.identity.id)}`}>
                    {t("connectors.binding.reviewNewIdentity")}
                  </Link>
                  {preview.pool_identity_id && (
                    <Link className="font-medium text-primary underline" to={"/identities?identity=" + encodeURIComponent(preview.pool_identity_id)}>
                      {t("hostPool.group")}
                    </Link>
                  )}
                  {preview.custody.key_origin === "host_agent" && (
                    <Button
                      type="button"
                      variant="outline"
                      disabled={!!busy}
                      onClick={() =>
                        void (async () => {
                          try {
                            const source = await api.getIdentity(preview.pool_identity_id ?? completed.identity.id);
                            if (!["issued", "deployed"].includes(source.status)) {
                              setActionError(t("connectors.binding.firstServerPending"));
                              return;
                            }
                            setLatestPoolSource(source);
                          } catch (error) {
                            setActionError(error instanceof Error ? error.message : String(error));
                            return;
                          }
                          reset();
                          setValue("mode", "pool");
                          setAttempted(false);
                          setCompleted(null);
                          setResumed(null);
                          setPreview(null);
                          setRequestKey(null);
                          setActionError(null);
                          setStep(0);
                        })()
                      }
                    >
                      {t("connectors.binding.addServer")}
                    </Button>
                  )}
                  {completed.replaced_identity_id ? (
                    <Link className="font-medium text-primary underline" to={`/identities?identity=${encodeURIComponent(completed.replaced_identity_id)}`}>
                      {t("connectors.binding.reviewOriginalIdentity")}
                    </Link>
                  ) : null}
                </div>
              </div>
            ) : (
              <Button type="button" onClick={() => void execute()} disabled={Boolean(busy) || !preview.ready}>
                {busy === "execute" ? t("connectors.binding.queueing") : t(attempted ? "connectors.binding.retry" : "connectors.binding.authorize")}
              </Button>
            )}
          </div>
        ) : null}
      </StepShell>
      {actionError && approvalPending ? (
        <div role="status" className="rounded-control border border-border bg-muted/30 px-3 py-2 text-sm">
          <p className="font-medium">{t("connectors.binding.waitingApproval")}</p>
          <p className="wrap-anywhere text-muted-foreground">{actionError}</p>
        </div>
      ) : actionError ? (
        <ErrorState title={t("connectors.binding.actionFailed")}>{actionError}</ErrorState>
      ) : null}
      {selectedTarget && !selectedTarget.enabled ? <p className="text-sm text-status-warning">{t("connectors.targetReadiness.disabledHelp")}</p> : null}
    </div>
  );
}

function targetVerificationName(target: DeploymentTarget | undefined): string {
  const value = target?.config?.verify_server_name;
  return typeof value === "string" ? value.trim() : "";
}

function Fact({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="min-w-0">
      <dt className="font-medium text-muted-foreground">{label}</dt>
      <dd className={`${mono ? "font-mono text-xs" : ""} wrap-break-word`}>{value}</dd>
    </div>
  );
}

function ReviewList({ title, items, mono = false }: { title: string; items: string[]; mono?: boolean }) {
  return (
    <section>
      <h3 className="text-sm font-semibold">{title}</h3>
      <ul className={`mt-1 grid list-disc gap-1 ps-5 text-sm text-muted-foreground ${mono ? "font-mono text-xs" : ""}`}>
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </section>
  );
}
