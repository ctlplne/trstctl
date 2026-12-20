import { useRef, useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { Link } from "react-router-dom";
import { KeyRound, Loader2 } from "lucide-react";
import { useAuth } from "@/auth/AuthProvider";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { ApiError, api, type DynamicLeaseRequest } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useCapabilities, useCapabilityExecution } from "@/lib/capabilities";
import { pendingLeaseID } from "@/pages/secrets/LeaseRequestHistory";

const leaseFields = z.object({ provider: z.string().trim().min(1), role: z.string().trim().min(1) });
type LeaseFields = z.infer<typeof leaseFields>;

// Keep the request in the signed-in wizard so a step change cannot turn a retry into a second login.
// The returned credential must never enter React state, the URL or browser storage.
export type WizardLeaseAttempt = { request: DynamicLeaseRequest; id: string } & (
  | { state: "sending" | "unknown"; key: string }
  | { state: "issued"; expires: string }
);

export function WizardLeaseProof({
  attempt,
  onChange,
  disabled,
}: {
  attempt: WizardLeaseAttempt | null;
  onChange: (next: WizardLeaseAttempt | null) => void;
  disabled: boolean;
}) {
  const { t, formatDateTime } = useTranslation();
  const { preview, user } = useAuth();
  const read = useCan("secrets:read");
  const write = useCan("secrets:write");
  const { error: unavailable } = useCapabilities();
  const issue = useCapabilityExecution("F65", "issueDynamicSecretLease");
  const submitting = useRef(false);
  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<LeaseFields>({
    resolver: zodResolver(leaseFields),
    mode: "onTouched",
    defaultValues: { provider: attempt?.request.provider ?? "postgres", role: attempt?.request.role ?? "readonly" },
  });
  const [rejected, setRejected] = useState(false);
  const allowed = !preview && read && write && !unavailable && issue.runnable;
  const sending = attempt?.state === "sending";
  const retry = attempt?.state === "unknown";

  async function submit(fields: LeaseFields) {
    if (disabled || !allowed || sending || attempt?.state === "issued" || submitting.current) return;
    const request = attempt?.request ?? { ...fields, ttl_seconds: 900 };
    const key = attempt?.state === "unknown" ? attempt.key : newIdempotencyKey();
    const id = attempt?.id ?? "";
    submitting.current = true;
    setRejected(false);
    onChange({ state: "sending", request, key, id });
    try {
      const result = await api.issueDynamicLease(request, key);
      if (
        typeof result.id !== "string" ||
        !/^lease-[a-zA-Z0-9-]{1,80}$/.test(result.id) ||
        (id && id !== result.id) ||
        (result.requested_by && result.requested_by !== user?.subject) ||
        result.provider !== request.provider ||
        result.role !== request.role ||
        result.state !== "active" ||
        !(Date.parse(result.expires_at) > Date.parse(result.issued_at))
      ) {
        onChange({ state: "unknown", request, key, id });
        return;
      }
      onChange({ state: "issued", request, id: result.id, expires: result.expires_at });
    } catch (error) {
      if (!attempt && error instanceof ApiError && error.status >= 400 && error.status < 500 && error.status !== 408) {
        onChange(null);
        setRejected(true);
      } else {
        // An earlier lost response is still uncertain even if the retry was refused.
        onChange({ state: "unknown", request, key, id: id || pendingLeaseID(error) });
      }
    } finally {
      submitting.current = false;
    }
  }

  return (
    <details open={!!attempt || rejected} className="rounded-control border border-border bg-card">
      <summary className="cursor-pointer px-4 py-3 text-sm font-medium">{t("wizard.integrations.leaseDisclosure")}</summary>
      <form
        noValidate
        onSubmit={(event) => void handleSubmit(submit)(event)}
        className="grid gap-3 border-t border-border p-4 text-sm"
        aria-labelledby="lease-proof-heading"
      >
        <div className="flex items-start gap-2">
          <KeyRound className="mt-0.5 h-4 w-4 text-brand-accent" aria-hidden="true" />
          <h4 id="lease-proof-heading" className="font-semibold">
            {t("wizard.integrations.lease.heading")}
          </h4>
        </div>
        {read && !preview && (
          <div className="grid gap-1">
            <Link to="/secrets/engines" target="_blank" rel="noopener noreferrer" className="w-fit text-link underline">
              {t("wizard.integrations.lease.open")}
            </Link>
            <p>
              {t("wizard.integrations.lease.guide", {
                setup: t("secrets.route.enginesAction"),
                open: t("secrets.tasks.dynamic.action"),
                history: t("secrets.history.title"),
              })}
            </p>
          </div>
        )}
        {!allowed ? (
          <p role="status">{issue.checking ? t("secrets.dynamic.loading") : t("wizard.integrations.lease.blocked")}</p>
        ) : (
          <>
            <p>{t("wizard.integrations.lease.effect")}</p>
            <fieldset disabled={disabled || !!attempt} className="grid gap-3 sm:grid-cols-2">
              <label htmlFor="wizard-lease-provider" className="grid gap-1 font-medium">
                {t("wizard.integrations.lease.provider")}
                <input
                  id="wizard-lease-provider"
                  {...register("provider", { onChange: () => setRejected(false) })}
                  required
                  aria-invalid={!!errors.provider}
                  aria-describedby={errors.provider ? "wizard-lease-provider-error" : undefined}
                  className="rounded-control border border-border bg-background px-3 py-2"
                />
                {errors.provider && (
                  <span role="alert" id="wizard-lease-provider-error">
                    {t("wizard.integrations.lease.required")}
                  </span>
                )}
              </label>
              <label htmlFor="wizard-lease-role" className="grid gap-1 font-medium">
                {t("wizard.integrations.lease.role")}
                <input
                  id="wizard-lease-role"
                  {...register("role", { onChange: () => setRejected(false) })}
                  required
                  aria-invalid={!!errors.role}
                  aria-describedby={errors.role ? "wizard-lease-role-error" : undefined}
                  className="rounded-control border border-border bg-background px-3 py-2"
                />
                {errors.role && (
                  <span role="alert" id="wizard-lease-role-error">
                    {t("wizard.integrations.lease.required")}
                  </span>
                )}
              </label>
            </fieldset>
            {rejected && <p role="alert">{t("wizard.integrations.lease.rejected")}</p>}
            {retry && <p role="alert">{attempt.id ? t("secrets.history.saved", { id: attempt.id }) : t("secrets.history.timeout")}</p>}
            {attempt?.state === "issued" ? (
              <p role="status" className="break-words">
                {t("wizard.integrations.lease.receipt", { id: attempt.id, expires: formatDateTime(attempt.expires, undefined, { timeStyle: "long" }) })}
              </p>
            ) : (
              <Button type="submit" className="justify-self-start" disabled={disabled || sending || isSubmitting}>
                {sending && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
                {retry ? t("secrets.dynamic.retry") : t("source.issue.dynamic.lease.7f0d0fe084")}
              </Button>
            )}
          </>
        )}
      </form>
    </details>
  );
}
