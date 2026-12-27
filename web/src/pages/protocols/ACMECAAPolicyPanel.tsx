import { useEffect, useRef, useState } from "react";
import { Dialog } from "@/components/Dialog";
import { ErrorState, LoadingState, PermissionDeniedState, UnavailableState } from "@/components/StatePrimitives";
import { StatusBadge } from "@/components/StatusBadge";
import { Eyebrow } from "@/components/typography";
import { useCan } from "@/components/rbac";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useTranslation } from "@/i18n/I18nProvider";
import { getACMECAAPolicy, putACMECAAPolicy } from "@/lib/acmeCAAPolicyApi";
import { ApiError } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { useRetryKey } from "@/lib/useRetryKey";
import { who } from "@/lib/people";

type PolicyRead = { kind: "ready"; policy: Awaited<ReturnType<typeof getACMECAAPolicy>> } | { kind: "permission-denied" } | { kind: "unavailable" };

async function readPolicy(signal: AbortSignal): Promise<PolicyRead> {
  try {
    return { kind: "ready", policy: await getACMECAAPolicy(signal) };
  } catch (error) {
    if (error instanceof ApiError && error.status === 403) return { kind: "permission-denied" };
    // A deployment without the ACME server answers 404, 501 or 503. That is not a fault of the installation.
    if (error instanceof ApiError && [404, 501, 503].includes(error.status)) return { kind: "unavailable" };
    throw error;
  }
}

const queryKey = ["acme", "caa-policy"] as const;

/** The tenant-wide CAA issuer of the ACME server: the one setting that decides
 * which orders the server refuses because DNS names another CA. */
export function ACMECAAPolicyPanel() {
  const { t, formatDateTime } = useTranslation();
  const canRead = useCan("issuers:read");
  const canWrite = useCan("issuers:write");
  const queryClient = useQueryClient();
  const policyQuery = useApiQuery(queryKey, ({ signal }) => readPolicy(signal), { enabled: canRead, retry: false });
  const [draft, setDraft] = useState("");
  const [edited, setEdited] = useState(false);
  const [reviewing, setReviewing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const submitting = useRef(false);
  const openerRef = useRef<HTMLButtonElement>(null);
  const retry = useRetryKey();

  const read = policyQuery.data;
  const policy = read?.kind === "ready" ? read.policy : null;
  useEffect(() => {
    if (policy && !edited) setDraft(policy.issuer_domain);
  }, [policy, edited]);

  const proposed = draft.trim().toLowerCase();
  const shapeError = /\s|:\/\//.test(proposed) ? t("protocols.caaPolicy.shapeError") : undefined;
  const unchanged = policy !== null && proposed === policy.issuer_domain;

  async function apply() {
    if (submitting.current) return;
    submitting.current = true;
    setBusy(true);
    setError(null);
    try {
      const input = { issuer_domain: proposed, edit_revision: policy?.edit_revision };
      const saved = await putACMECAAPolicy(input, retry.keyFor(input));
      retry.finish();
      const next: PolicyRead = { kind: "ready", policy: saved };
      queryClient.setQueryData<PolicyRead>(queryKey, next);
      setEdited(false);
      setDraft(saved.issuer_domain);
      setReviewing(false);
      setNotice(saved.enforced ? t("protocols.caaPolicy.savedOn", { issuer: saved.issuer_domain }) : t("protocols.caaPolicy.savedOff"));
    } catch (failure) {
      setError(apiProblemMessage(failure, t("protocols.caaPolicy.saveFailed")));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }

  return (
    <>
      <Card aria-labelledby="acme-caa-heading" role="region">
        <CardHeader>
          <CardTitle id="acme-caa-heading">{t("protocols.caaPolicy.heading")}</CardTitle>
          <p className="text-sm text-muted-foreground">{t("protocols.caaPolicy.summary")}</p>
        </CardHeader>
        <CardContent className="grid gap-4">
          {!canRead || read?.kind === "permission-denied" ? (
            <PermissionDeniedState>{t("protocols.caaPolicy.readDenied")}</PermissionDeniedState>
          ) : policyQuery.error ? (
            <ErrorState title={t("protocols.caaPolicy.loadFailed")}>{policyQuery.error}</ErrorState>
          ) : policyQuery.loading ? (
            <LoadingState>{t("protocols.caaPolicy.loading")}</LoadingState>
          ) : read?.kind === "unavailable" || !policy ? (
            <UnavailableState title={t("protocols.caaPolicy.unavailable")}>{t("protocols.caaPolicy.unavailableDetail")}</UnavailableState>
          ) : (
            <>
              <div className="grid gap-1">
                <StatusBadge
                  value={policy.enforced ? "enforced" : "off"}
                  label={policy.enforced ? t("protocols.caaPolicy.enforced", { issuer: policy.issuer_domain }) : t("protocols.caaPolicy.notEnforced")}
                  tone={policy.enforced ? "success" : "neutral"}
                />
                {policy.set_by && policy.set_at ? (
                  <p className="text-caption text-muted-foreground">
                    {t("protocols.caaPolicy.setBy", { who: who(policy.set_by, policy.set_by_person), at: formatDateTime(policy.set_at) })}
                  </p>
                ) : null}
              </div>
              {canWrite ? (
                <form
                  className="grid gap-3 md:grid-cols-[minmax(0,1fr)_auto] md:items-start"
                  aria-label={t("protocols.caaPolicy.formLabel")}
                  onSubmit={(event) => {
                    event.preventDefault();
                    if (shapeError || unchanged) return;
                    setError(null);
                    setNotice(null);
                    setReviewing(true);
                  }}
                >
                  <Field label={t("protocols.caaPolicy.issuer")} description={t("protocols.caaPolicy.issuerHelp")} error={shapeError}>
                    {(control) => (
                      <Input
                        {...control}
                        value={draft}
                        autoComplete="off"
                        spellCheck={false}
                        placeholder={t("protocols.caaPolicy.issuerExample")}
                        onChange={(event) => {
                          setDraft(event.target.value);
                          setEdited(true);
                        }}
                      />
                    )}
                  </Field>
                  <Button ref={openerRef} type="submit" className="md:mt-6" disabled={Boolean(shapeError) || unchanged}>
                    {proposed === "" ? t("protocols.caaPolicy.reviewOff") : t("protocols.caaPolicy.review")}
                  </Button>
                </form>
              ) : (
                <p className="text-caption text-muted-foreground">{t("protocols.caaPolicy.writeDenied")}</p>
              )}
              <details className="border-t border-border pt-3 text-sm">
                <summary className="cursor-pointer font-medium">{t("protocols.caaPolicy.covers")}</summary>
                <p className="mt-2 text-muted-foreground">{policy.guidance}</p>
              </details>
            </>
          )}
          {notice ? (
            <p role="status" className="rounded-control border border-status-success/30 bg-status-success/10 p-3 text-sm">
              {notice}
            </p>
          ) : null}
        </CardContent>
      </Card>

      <Dialog
        open={reviewing}
        onClose={() => (busy ? undefined : setReviewing(false))}
        titleId="acme-caa-review-title"
        descriptionId="acme-caa-review-description"
        returnFocusRef={openerRef}
      >
        <div className="grid gap-1">
          <h2 id="acme-caa-review-title" className="text-title font-semibold">
            {t("protocols.caaPolicy.reviewTitle")}
          </h2>
          <p id="acme-caa-review-description" className="text-sm text-muted-foreground">
            {proposed === "" ? t("protocols.caaPolicy.reviewOffEffect") : t("protocols.caaPolicy.reviewOnEffect", { issuer: proposed })}
          </p>
        </div>
        <dl className="grid gap-2 text-sm">
          <div>
            <Eyebrow as="dt">{t("protocols.caaPolicy.reviewBefore")}</Eyebrow>
            <dd>{policy?.enforced ? policy.issuer_domain : t("protocols.caaPolicy.notEnforced")}</dd>
          </div>
          <div>
            <Eyebrow as="dt">{t("protocols.caaPolicy.reviewAfter")}</Eyebrow>
            <dd>{proposed === "" ? t("protocols.caaPolicy.notEnforced") : proposed}</dd>
          </div>
        </dl>
        {error ? <ErrorState title={t("protocols.caaPolicy.refused")}>{error}</ErrorState> : null}
        <div className="flex flex-wrap justify-end gap-2">
          <Button type="button" variant="outline" disabled={busy} onClick={() => setReviewing(false)}>
            {t("protocols.caaPolicy.cancel")}
          </Button>
          <Button type="button" loading={busy} disabled={busy} onClick={() => void apply()}>
            {proposed === "" ? t("protocols.caaPolicy.confirmOff") : t("protocols.caaPolicy.confirm")}
          </Button>
        </div>
      </Dialog>
    </>
  );
}
