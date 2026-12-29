import { useState, type FormEvent } from "react";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type WorkloadAttesterTrustSource, type WorkloadAttesterTrustSourceRequest } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { trustSourceReplacement } from "./trustSourceReplacement";

type Mode = "change" | "test" | null;

const list = (value: string) => value.split(/[\s,]+/).filter(Boolean);

function proofBase64(proof: string): string {
  return btoa(String.fromCharCode(...new TextEncoder().encode(proof.trim())));
}

/** Change, try out and switch off one trust source. */
export function TrustSourceActions({ source, onChanged }: { source: WorkloadAttesterTrustSource; onChanged: (source: WorkloadAttesterTrustSource) => void }) {
  const { t } = useTranslation();
  const [mode, setMode] = useState<Mode>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<string | null>(null);
  if (source.revoked_at) return null;

  async function run(work: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await work();
    } catch (err) {
      setError(apiProblemMessage(err, t("workloads.trustActions.failed")));
    } finally {
      setBusy(false);
    }
  }

  const replace = (input: WorkloadAttesterTrustSourceRequest) =>
    run(async () => {
      onChanged(await api.updateWorkloadAttesterTrustSource(source.id, { ...input, edit_revision: source.edit_revision }));
      setMode(null);
    });

  function change(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const text = (name: string) => String(data.get(name) ?? "").trim();
    const input = trustSourceReplacement(source);
    input.issuer = text("issuer");
    input.audience = text("audience");
    if (source.method === "k8s_sat") {
      input.allowed_namespaces = list(text("allowed_namespaces"));
      input.allowed_service_accounts = list(text("allowed_service_accounts"));
    }
    if (input.allowed_accounts) input.allowed_accounts = list(text("allowed_accounts"));
    void replace(input);
  }

  function test(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const proof = String(new FormData(event.currentTarget).get("proof") ?? "");
    void run(async () => {
      const result = await api.testWorkloadAttesterTrustSource(source.id, { payload_base64: proofBase64(proof) });
      setOutcome(
        result.accepted ? t("workloads.trustActions.accepted", { subject: result.subject }) : t("workloads.trustActions.refused", { reason: result.reason }),
      );
    });
  }

  function open(next: Mode) {
    setError(null);
    setOutcome(null);
    setMode(next);
  }

  const titleId = `trust-source-${mode}-${source.id}`;
  return (
    <>
      <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => open("change")}>
        {t("workloads.trustActions.change")}
      </Button>
      <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => open("test")}>
        {t("workloads.trustActions.test")}
      </Button>
      {source.admin_review_required ? null : (
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={busy}
          onClick={() => void replace({ ...trustSourceReplacement(source), enabled: !source.configured_enabled })}
        >
          {t(source.configured_enabled ? "workloads.trustActions.switchOff" : "workloads.trustActions.switchOn")}
        </Button>
      )}
      {error && !mode ? <p className="text-xs text-destructive">{error}</p> : null}
      {mode ? (
        <Dialog
          open
          titleId={titleId}
          onClose={() => {
            if (!busy) setMode(null);
          }}
          closeOnBackdropClick={false}
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          overlayClassName="absolute inset-0 bg-black/55"
          panelClassName="relative w-full max-w-2xl rounded-panel border border-border bg-card p-5 shadow-elevation2"
        >
          <form className="grid gap-3" onSubmit={mode === "change" ? change : test}>
            <h2 id={titleId} className="text-title font-semibold">
              {t(mode === "change" ? "workloads.trustActions.changeHeading" : "workloads.trustActions.testHeading", { name: source.name })}
            </h2>
            {mode === "change" ? (
              <>
                <label className="grid gap-1 text-sm font-medium">
                  {t("workloads.attestation.issuer")}
                  <Input name="issuer" defaultValue={source.issuer ?? ""} />
                </label>
                <label className="grid gap-1 text-sm font-medium">
                  {t("workloads.attestation.audience")}
                  <Input name="audience" defaultValue={source.audience ?? ""} />
                </label>
                {source.method === "k8s_sat" ? (
                  <>
                    <label className="grid gap-1 text-sm font-medium">
                      {t("workloads.trustActions.namespaces")}
                      <Input className="font-mono text-xs" name="allowed_namespaces" defaultValue={(source.allowed_namespaces ?? []).join(" ")} />
                    </label>
                    <label className="grid gap-1 text-sm font-medium">
                      {t("workloads.trustActions.serviceAccounts")}
                      <Input className="font-mono text-xs" name="allowed_service_accounts" defaultValue={(source.allowed_service_accounts ?? []).join(" ")} />
                      <span className="text-xs font-normal text-muted-foreground">{t("workloads.trustActions.serviceAccountsHelp")}</span>
                    </label>
                  </>
                ) : null}
                {trustSourceReplacement(source).allowed_accounts ? (
                  <label className="grid gap-1 text-sm font-medium">
                    {t("workloads.attestation.allowedAccounts")}
                    <Input className="font-mono text-xs" name="allowed_accounts" defaultValue={(source.allowed_accounts ?? []).join(" ")} required />
                  </label>
                ) : null}
              </>
            ) : (
              <label className="grid gap-1 text-sm font-medium">
                {t("workloads.trustActions.proof")}
                <Textarea className="min-h-32 font-mono text-xs" name="proof" required autoComplete="off" />
                <span className="text-xs font-normal text-muted-foreground">{t("workloads.trustActions.proofHelp")}</span>
              </label>
            )}
            {outcome ? (
              <p role="status" className="text-sm">
                {outcome}
              </p>
            ) : null}
            {error ? (
              <p role="alert" className="text-sm text-destructive">
                {error}
              </p>
            ) : null}
            <div className="flex flex-wrap gap-2">
              <Button type="submit" disabled={busy}>
                {t(mode === "change" ? "workloads.trustActions.save" : "workloads.trustActions.runTest")}
              </Button>
              <Button type="button" variant="outline" disabled={busy} onClick={() => setMode(null)}>
                {t("workloads.trustActions.close")}
              </Button>
            </div>
          </form>
        </Dialog>
      ) : null}
    </>
  );
}
