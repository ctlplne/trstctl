import { useState } from "react";
import { Checkbox } from "@/components/ui/checkbox";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { useTranslation } from "@/i18n/I18nProvider";
import { Field } from "@/components/ui/field";
import { Textarea } from "@/components/ui/textarea";
import { Button } from "@/components/ui/button";
import { CapabilityActionNotice } from "@/components/CapabilityTruth";
import { useCapabilityExecution } from "@/lib/capabilities";
import { wizardIssuanceRetryForm, type WizardIssuanceRetryForm, type WizardPublicResult } from "@/lib/wizardFirstCertificate";

export function FirstIssuanceRetryForm({
  result,
  savedReason,
  busy,
  onRetry,
  vaultSigning,
}: {
  result: WizardPublicResult;
  savedReason?: string;
  busy: boolean;
  onRetry: (reason: string, refusalDigest?: string) => Promise<void>;
  vaultSigning?: "authorized" | "restricted";
}) {
  const { t } = useTranslation();
  const [confirmed, confirm] = useState<string>();
  const action = useCapabilityExecution("F4", "retryFirstIssuance");
  const {
    register,
    handleSubmit,
    formState: { errors },
  } = useForm<WizardIssuanceRetryForm>({
    resolver: zodResolver(wizardIssuanceRetryForm),
    defaultValues: { reason: savedReason ?? "" },
  });
  if (result.delivery?.status !== "failed" || !result.retry) return null;
  const refusal = result.retry.vault_refusal_sha256;
  if (refusal !== undefined && vaultSigning !== "authorized")
    return <p role="status">{t(vaultSigning === "restricted" ? "request.vault.noSigning" : "request.vault.openApproval")}</p>;
  const ready = action.runnable && !busy && (refusal === undefined || (refusal === confirmed && /^[a-f0-9]{64}$/.test(refusal)));
  return (
    <div className="grid gap-3">
      {result.state === "issued" && <p role="alert">{t("wizard.firstLeaf.deliveryFailed")}</p>}
      <p role="status">{result.retry.reason}</p>
      {result.retry.allowed && (
        <>
          <p className="text-caption text-muted-foreground">{t("wizard.firstLeaf.recoveryHelp")}</p>
          <CapabilityActionNotice action={action} />
          <form
            className="grid gap-3"
            onSubmit={(event) =>
              void handleSubmit(async ({ reason }) => {
                if (ready) {
                  if (refusal === undefined) await onRetry(reason);
                  else await onRetry(reason, refusal);
                }
              })(event)
            }
          >
            <Field label={t("wizard.firstLeaf.recoveryReason")} required error={errors.reason ? t("wizard.firstLeaf.recoveryReasonError") : undefined}>
              {(control) => (
                <Textarea
                  {...control}
                  {...register("reason")}
                  readOnly={savedReason !== undefined}
                  disabled={busy || !action.runnable}
                  maxLength={1024}
                  rows={2}
                />
              )}
            </Field>
            {refusal !== undefined ? (
              <label className="flex items-start gap-2 text-sm">
                <Checkbox
                  checked={confirmed === refusal}
                  onChange={(e) => confirm(e.target.checked ? refusal : undefined)}
                  disabled={busy || !action.runnable}
                />
                <span>{t("request.vault.signingConsent")}</span>
              </label>
            ) : null}
            <Button type="submit" className="h-auto min-h-8 max-w-full justify-self-start py-1 whitespace-normal wrap-anywhere" disabled={!ready}>
              {t(
                savedReason !== undefined
                  ? "wizard.firstLeaf.recoveryRepeat"
                  : refusal !== undefined
                    ? "request.vault.signingSubmit"
                    : "wizard.firstLeaf.recoverySubmit",
              )}
            </Button>
          </form>
        </>
      )}
    </div>
  );
}
