import { useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { IdentityPicker } from "@/components/IdentityPicker";
import { ErrorState } from "@/components/StatePrimitives";
import { Eyebrow } from "@/components/typography";
import { StepShell } from "@/components/wizard/StepShell";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import { api } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import type { RehearsalScenario, RehearsalScenarioRequest } from "@/lib/api-types.gen";
import { useApiQuery } from "@/lib/query";
import { rehearsalCandidateKinds, rehearsalKinds, reviseRehearsalScenario, saveRehearsalScenario, type RehearsalStep } from "@/lib/rehearsalsApi";
import { useRetryKey } from "@/lib/useRetryKey";
import { candidateName, kindHelp, kindName } from "./rehearsalCopy";

const stepLimit = 32;

type Draft = {
  name: string;
  kind: RehearsalScenarioRequest["kind"];
  candidateKind: RehearsalScenarioRequest["candidate"]["kind"];
  candidateRef: string;
  candidateRevision: string;
  dataKind: RehearsalScenarioRequest["data_set"]["kind"];
  identityIDs: string[];
  secretRefs: string[];
  failureSource: string;
  failureRef: string;
  failureStep: string;
  failureCode: string;
  ownSteps: boolean;
  steps: RehearsalStep[];
};

function draftFrom(scenario: RehearsalScenario | null): Draft {
  return {
    name: scenario?.name ?? "",
    kind: scenario?.kind ?? "target_outage",
    candidateKind: scenario?.candidate.kind ?? "identity",
    candidateRef: scenario?.candidate.ref ?? "",
    candidateRevision: scenario?.candidate.revision ?? "",
    dataKind: scenario?.data_set.kind ?? "identities",
    identityIDs: scenario?.data_set.identity_ids ?? [],
    secretRefs: scenario?.data_set.secret_refs ?? [],
    failureSource: scenario?.data_set.failure?.source ?? "",
    failureRef: scenario?.data_set.failure?.ref ?? "",
    failureStep: scenario?.data_set.failure?.step ?? "",
    failureCode: scenario?.data_set.failure?.code ?? "",
    ownSteps: scenario !== null,
    steps: scenario?.steps ?? [],
  };
}

function requestFrom(draft: Draft): RehearsalScenarioRequest {
  const failure = {
    source: draft.failureSource.trim(),
    ref: draft.failureRef.trim(),
    ...(draft.failureStep.trim() ? { step: draft.failureStep.trim() } : {}),
    ...(draft.failureCode.trim() ? { code: draft.failureCode.trim() } : {}),
  };
  return {
    name: draft.name.trim(),
    kind: draft.kind,
    candidate: {
      kind: draft.candidateKind,
      ref: draft.candidateRef.trim(),
      ...(draft.candidateRevision.trim() ? { revision: draft.candidateRevision.trim() } : {}),
    },
    data_set:
      draft.dataKind === "identities"
        ? { kind: "identities", identity_ids: draft.identityIDs, ...(draft.secretRefs.length > 0 ? { secret_refs: draft.secretRefs } : {}) }
        : { kind: "scrubbed_failure", failure, ...(draft.secretRefs.length > 0 ? { secret_refs: draft.secretRefs } : {}) },
    // With no steps the server writes the ones it proposes for the kind.
    ...(draft.ownSteps
      ? { steps: draft.steps.map((step) => ({ action: step.action.trim(), expect: step.expect.trim(), ...(step.target ? { target: step.target } : {}) })) }
      : {}),
  };
}

/** Save a failure scenario in five steps; the last is a review of exactly what
 * is saved. Everything the console already knows is chosen, not typed. */
export function RehearsalScenarioWizard({
  scenario,
  onDone,
  onCancel,
}: {
  scenario: RehearsalScenario | null;
  onDone: (saved: RehearsalScenario) => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  const [step, setStep] = useState(0);
  const [draft, setDraft] = useState<Draft>(() => draftFrom(scenario));
  const [pendingIdentity, setPendingIdentity] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const retry = useRetryKey();
  const set = (patch: Partial<Draft>) => setDraft((current) => ({ ...current, ...patch }));

  const needIdentities = (step === 1 && draft.candidateKind === "identity") || (step === 2 && draft.dataKind === "identities") || step === 4;
  const identities = useApiQuery(["rehearsal-identities"], () => api.identities(), { enabled: needIdentities, retry: false });
  const issuers = useApiQuery(["rehearsal-issuers"], () => api.issuers(), { enabled: step === 1 && draft.candidateKind === "issuer", retry: false });
  const profiles = useApiQuery(["rehearsal-profiles"], () => api.profiles(), { enabled: step === 1 && draft.candidateKind === "profile", retry: false });
  const needTargets = (step === 1 && draft.candidateKind === "target") || (step === 3 && draft.ownSteps);
  const targets = useApiQuery(["rehearsal-targets"], () => api.connectorTargets(), { enabled: needTargets, retry: false });
  const identityRoster = identities.data ?? [];
  const identityKnown = (id: string) => identityRoster.some((identity) => identity.id === id);
  const identityName = (id: string) => identityRoster.find((identity) => identity.id === id)?.name ?? id;

  const candidateReady =
    draft.candidateRef.trim() !== "" && (draft.candidateKind !== "identity" || identityKnown(draft.candidateRef.trim()) || identities.error !== null);
  const dataReady = draft.dataKind === "identities" ? true : draft.failureSource.trim() !== "" && draft.failureRef.trim() !== "";
  const stepsReady = !draft.ownSteps || (draft.steps.length > 0 && draft.steps.every((row) => row.action.trim() !== "" && row.expect.trim() !== ""));
  const gates = [draft.name.trim() !== "", candidateReady, dataReady, stepsReady];
  const hints = [
    t("incidents.rehearsal.wizard.hintName"),
    t("incidents.rehearsal.wizard.hintCandidate"),
    t("incidents.rehearsal.wizard.hintData"),
    t("incidents.rehearsal.wizard.hintSteps"),
  ];

  async function save() {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const request = requestFrom(draft);
      const saved = scenario
        ? await reviseRehearsalScenario(scenario.id, { ...request, edit_revision: scenario.edit_revision }, retry.keyFor([scenario.id, request]))
        : await saveRehearsalScenario(request, retry.keyFor(["new", request]));
      retry.finish();
      onDone(saved);
    } catch (failure) {
      setError(apiProblemMessage(failure, t("incidents.rehearsal.wizard.saveFailed")));
    } finally {
      setBusy(false);
    }
  }

  function candidatePicker() {
    switch (draft.candidateKind) {
      case "identity":
        return (
          <Field
            label={t("incidents.rehearsal.wizard.candidateIdentity")}
            description={identities.error ? t("incidents.rehearsal.wizard.rosterFailed") : t("incidents.rehearsal.wizard.candidateIdentityHelp")}
          >
            {(control) => (
              <IdentityPicker id={control.id} value={draft.candidateRef} onChange={(value) => set({ candidateRef: value })} identities={identityRoster} />
            )}
          </Field>
        );
      case "issuer":
        return (
          <RosterSelect
            label={t("incidents.rehearsal.wizard.candidateIssuer")}
            value={draft.candidateRef}
            onChange={(value) => set({ candidateRef: value })}
            loading={issuers.loading}
            failed={issuers.error !== null}
            options={(issuers.data ?? []).map((issuer) => ({ value: issuer.id, label: issuer.name }))}
          />
        );
      case "profile":
        // A profile is named, not numbered: the rehearsal reads the active profile of that name.
        return profiles.error !== null ? (
          <Field label={t("incidents.rehearsal.wizard.candidateProfile")} description={t("incidents.rehearsal.wizard.candidateProfileTyped")}>
            {(control) => <Input {...control} value={draft.candidateRef} autoComplete="off" onChange={(event) => set({ candidateRef: event.target.value })} />}
          </Field>
        ) : (
          <RosterSelect
            label={t("incidents.rehearsal.wizard.candidateProfile")}
            help={
              !profiles.loading && (profiles.data ?? []).length === 0
                ? t("incidents.rehearsal.wizard.candidateProfileNone")
                : t("incidents.rehearsal.wizard.candidateProfileHelp")
            }
            value={draft.candidateRef}
            onChange={(value) => set({ candidateRef: value })}
            loading={profiles.loading}
            failed={false}
            options={(profiles.data ?? []).map((profile) => ({ value: profile.name, label: profile.name }))}
          />
        );
      case "target":
        return (
          <RosterSelect
            label={t("incidents.rehearsal.wizard.candidateTarget")}
            value={draft.candidateRef}
            onChange={(value) => set({ candidateRef: value })}
            loading={targets.loading}
            failed={targets.error !== null}
            options={(targets.data?.items ?? []).map((target) => ({ value: target.id, label: target.name }))}
          />
        );
      default:
        return (
          <Field label={t("incidents.rehearsal.wizard.candidateBinary")} description={t("incidents.rehearsal.wizard.candidateBinaryHelp")}>
            {(control) => <Input {...control} value={draft.candidateRef} autoComplete="off" onChange={(event) => set({ candidateRef: event.target.value })} />}
          </Field>
        );
    }
  }

  const targetOptions = targets.data?.items ?? [];

  return (
    <div className="grid gap-3">
      <StepShell
        progressLabel={scenario ? t("incidents.rehearsal.wizard.editLabel") : t("incidents.rehearsal.wizard.newLabel")}
        currentIndex={step}
        steps={[
          { id: "kind", label: t("incidents.rehearsal.wizard.kindStep"), description: t("incidents.rehearsal.wizard.kindStepHelp") },
          { id: "candidate", label: t("incidents.rehearsal.wizard.candidateStep"), description: t("incidents.rehearsal.wizard.candidateStepHelp") },
          { id: "data", label: t("incidents.rehearsal.wizard.dataStep"), description: t("incidents.rehearsal.wizard.dataStepHelp") },
          { id: "steps", label: t("incidents.rehearsal.wizard.stepsStep"), description: t("incidents.rehearsal.wizard.stepsStepHelp") },
          { id: "review", label: t("incidents.rehearsal.wizard.reviewStep"), description: t("incidents.rehearsal.wizard.reviewStepHelp") },
        ]}
        nextDisabled={step < 4 ? !gates[step] : true}
        nextHint={step < 4 ? hints[step] : undefined}
        onPrevious={() => setStep((value) => Math.max(0, value - 1))}
        onNext={step === 4 ? undefined : () => setStep((value) => value + 1)}
      >
        {step === 0 ? (
          <div className="grid gap-3">
            <Field label={t("incidents.rehearsal.wizard.name")} description={t("incidents.rehearsal.wizard.nameHelp")} required>
              {(control) => (
                <Input {...control} value={draft.name} maxLength={200} autoComplete="off" onChange={(event) => set({ name: event.target.value })} />
              )}
            </Field>
            <Field label={t("incidents.rehearsal.wizard.kind")} description={t(kindHelp[draft.kind])}>
              {(control) => (
                <Select {...control} value={draft.kind} onChange={(event) => set({ kind: event.target.value as Draft["kind"] })}>
                  {rehearsalKinds.map((kind) => (
                    <option key={kind} value={kind}>
                      {t(kindName[kind])}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
          </div>
        ) : null}
        {step === 1 ? (
          <div className="grid gap-3">
            <Field label={t("incidents.rehearsal.wizard.candidateKind")} description={t("incidents.rehearsal.wizard.candidateKindHelp")}>
              {(control) => (
                <Select
                  {...control}
                  value={draft.candidateKind}
                  onChange={(event) => set({ candidateKind: event.target.value as Draft["candidateKind"], candidateRef: "" })}
                >
                  {rehearsalCandidateKinds.map((kind) => (
                    <option key={kind} value={kind}>
                      {t(candidateName[kind])}
                    </option>
                  ))}
                </Select>
              )}
            </Field>
            {candidatePicker()}
            <Field label={t("incidents.rehearsal.wizard.revision")} description={t("incidents.rehearsal.wizard.revisionHelp")}>
              {(control) => (
                <Input {...control} value={draft.candidateRevision} autoComplete="off" onChange={(event) => set({ candidateRevision: event.target.value })} />
              )}
            </Field>
          </div>
        ) : null}
        {step === 2 ? (
          <div className="grid gap-3">
            <Field label={t("incidents.rehearsal.wizard.dataKind")} description={t("incidents.rehearsal.wizard.dataKindHelp")}>
              {(control) => (
                <Select {...control} value={draft.dataKind} onChange={(event) => set({ dataKind: event.target.value as Draft["dataKind"] })}>
                  <option value="identities">{t("incidents.rehearsal.wizard.dataIdentities")}</option>
                  <option value="scrubbed_failure">{t("incidents.rehearsal.wizard.dataFailure")}</option>
                </Select>
              )}
            </Field>
            {draft.dataKind === "identities" ? (
              <div className="grid gap-3">
                <div className="grid gap-2 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-end">
                  <Field
                    label={t("incidents.rehearsal.wizard.addIdentity")}
                    description={identities.error ? t("incidents.rehearsal.wizard.rosterFailed") : undefined}
                  >
                    {(control) => <IdentityPicker id={control.id} value={pendingIdentity} onChange={setPendingIdentity} identities={identityRoster} />}
                  </Field>
                  <Button
                    type="button"
                    variant="outline"
                    disabled={!identityKnown(pendingIdentity) || draft.identityIDs.includes(pendingIdentity)}
                    onClick={() => {
                      set({ identityIDs: [...draft.identityIDs, pendingIdentity] });
                      setPendingIdentity("");
                    }}
                  >
                    <Plus className="h-4 w-4" aria-hidden="true" />
                    {t("incidents.rehearsal.wizard.add")}
                  </Button>
                </div>
                {draft.identityIDs.length === 0 ? (
                  <p className="text-sm text-muted-foreground">{t("incidents.rehearsal.wizard.noIdentities")}</p>
                ) : (
                  <ul className="grid gap-1" aria-label={t("incidents.rehearsal.wizard.chosenIdentities")}>
                    {draft.identityIDs.map((id) => (
                      <li key={id} className="flex items-center justify-between gap-2 rounded-control border border-border px-3 py-1.5 text-sm">
                        <span>{identityName(id)}</span>
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          aria-label={t("incidents.rehearsal.wizard.removeIdentity", { name: identityName(id) })}
                          onClick={() => set({ identityIDs: draft.identityIDs.filter((candidate) => candidate !== id) })}
                        >
                          <Trash2 className="h-4 w-4" aria-hidden="true" />
                        </Button>
                      </li>
                    ))}
                  </ul>
                )}
                {draft.secretRefs.length > 0 ? (
                  <p className="text-sm text-muted-foreground">{t("incidents.rehearsal.wizard.keepSecrets", { count: draft.secretRefs.length })}</p>
                ) : null}
              </div>
            ) : (
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label={t("incidents.rehearsal.wizard.failureSource")} description={t("incidents.rehearsal.wizard.failureSourceHelp")} required>
                  {(control) => (
                    <Input {...control} value={draft.failureSource} autoComplete="off" onChange={(event) => set({ failureSource: event.target.value })} />
                  )}
                </Field>
                <Field label={t("incidents.rehearsal.wizard.failureRef")} description={t("incidents.rehearsal.wizard.failureRefHelp")} required>
                  {(control) => (
                    <Input {...control} value={draft.failureRef} autoComplete="off" onChange={(event) => set({ failureRef: event.target.value })} />
                  )}
                </Field>
                <Field label={t("incidents.rehearsal.wizard.failureStep")}>
                  {(control) => (
                    <Input {...control} value={draft.failureStep} autoComplete="off" onChange={(event) => set({ failureStep: event.target.value })} />
                  )}
                </Field>
                <Field label={t("incidents.rehearsal.wizard.failureCode")}>
                  {(control) => (
                    <Input {...control} value={draft.failureCode} autoComplete="off" onChange={(event) => set({ failureCode: event.target.value })} />
                  )}
                </Field>
                <p className="text-caption text-muted-foreground sm:col-span-2">{t("incidents.rehearsal.wizard.noValues")}</p>
              </div>
            )}
          </div>
        ) : null}
        {step === 3 ? (
          <div className="grid gap-3">
            {!scenario ? (
              <div className="flex items-start gap-2 text-sm">
                <Checkbox id="rehearsal-own-steps" className="mt-1" checked={draft.ownSteps} onChange={(event) => set({ ownSteps: event.target.checked })} />
                <label htmlFor="rehearsal-own-steps" className="grid">
                  <span className="font-medium">{t("incidents.rehearsal.wizard.writeOwn")}</span>
                  <span className="text-muted-foreground">{t("incidents.rehearsal.wizard.writeOwnHelp")}</span>
                </label>
              </div>
            ) : (
              <p className="text-sm text-muted-foreground">{t("incidents.rehearsal.wizard.editStepsHelp")}</p>
            )}
            {!draft.ownSteps ? <p className="text-sm">{t("incidents.rehearsal.wizard.proposed", { kind: t(kindName[draft.kind]) })}</p> : null}
            {draft.ownSteps ? (
              <div className="grid gap-3">
                {draft.steps.map((row, index) => (
                  <fieldset key={index} className="grid gap-2 rounded-control border border-border p-3 md:grid-cols-3">
                    <legend className="px-1 text-caption font-medium">{t("incidents.rehearsal.wizard.stepN", { n: index + 1 })}</legend>
                    <Field label={t("incidents.rehearsal.wizard.action")}>
                      {(control) => (
                        <Input
                          {...control}
                          className="font-mono"
                          value={row.action}
                          autoComplete="off"
                          onChange={(event) =>
                            set({ steps: draft.steps.map((candidate, at) => (at === index ? { ...candidate, action: event.target.value } : candidate)) })
                          }
                        />
                      )}
                    </Field>
                    <Field label={t("incidents.rehearsal.wizard.expect")}>
                      {(control) => (
                        <Input
                          {...control}
                          className="font-mono"
                          value={row.expect}
                          autoComplete="off"
                          onChange={(event) =>
                            set({ steps: draft.steps.map((candidate, at) => (at === index ? { ...candidate, expect: event.target.value } : candidate)) })
                          }
                        />
                      )}
                    </Field>
                    <Field label={t("incidents.rehearsal.wizard.target")}>
                      {(control) => (
                        <Select
                          {...control}
                          value={row.target ?? ""}
                          onChange={(event) =>
                            set({
                              steps: draft.steps.map((candidate, at) => (at === index ? { ...candidate, target: event.target.value || undefined } : candidate)),
                            })
                          }
                        >
                          <option value="">{t("incidents.rehearsal.wizard.noTarget")}</option>
                          {row.target && !targetOptions.some((target) => target.id === row.target) ? <option value={row.target}>{row.target}</option> : null}
                          {targetOptions.map((target) => (
                            <option key={target.id} value={target.id}>
                              {target.name}
                            </option>
                          ))}
                        </Select>
                      )}
                    </Field>
                    <div className="md:col-span-3">
                      <Button type="button" size="sm" variant="ghost" onClick={() => set({ steps: draft.steps.filter((_, at) => at !== index) })}>
                        <Trash2 className="h-4 w-4" aria-hidden="true" />
                        {t("incidents.rehearsal.wizard.removeStep", { n: index + 1 })}
                      </Button>
                    </div>
                  </fieldset>
                ))}
                <div>
                  <Button
                    type="button"
                    variant="outline"
                    disabled={draft.steps.length >= stepLimit}
                    onClick={() => set({ steps: [...draft.steps, { action: "", expect: "" }] })}
                  >
                    <Plus className="h-4 w-4" aria-hidden="true" />
                    {t("incidents.rehearsal.wizard.addStep")}
                  </Button>
                </div>
              </div>
            ) : null}
          </div>
        ) : null}
        {step === 4 ? (
          <div className="grid gap-3">
            <dl className="grid gap-3 text-sm sm:grid-cols-2">
              <div>
                <Eyebrow as="dt">{t("incidents.rehearsal.wizard.name")}</Eyebrow>
                <dd>{draft.name.trim()}</dd>
              </div>
              <div>
                <Eyebrow as="dt">{t("incidents.rehearsal.wizard.kind")}</Eyebrow>
                <dd>{t(kindName[draft.kind])}</dd>
              </div>
              <div>
                <Eyebrow as="dt">{t("incidents.rehearsal.wizard.reviewCandidate")}</Eyebrow>
                <dd className="break-all">
                  {t(draft.candidateRevision.trim() ? "incidents.rehearsal.wizard.reviewCandidateAt" : "incidents.rehearsal.wizard.reviewCandidateValue", {
                    kind: t(candidateName[draft.candidateKind]),
                    ref: draft.candidateKind === "identity" ? identityName(draft.candidateRef) : draft.candidateRef,
                    revision: draft.candidateRevision.trim(),
                  })}
                </dd>
              </div>
              <div>
                <Eyebrow as="dt">{t("incidents.rehearsal.wizard.reviewData")}</Eyebrow>
                <dd>
                  {draft.dataKind === "identities"
                    ? t("incidents.rehearsal.wizard.reviewIdentities", { count: draft.identityIDs.length })
                    : t("incidents.rehearsal.wizard.reviewFailure", { source: draft.failureSource.trim(), ref: draft.failureRef.trim() })}
                </dd>
              </div>
              <div className="sm:col-span-2">
                <Eyebrow as="dt">{t("incidents.rehearsal.wizard.stepsStep")}</Eyebrow>
                <dd>
                  {draft.ownSteps
                    ? t("incidents.rehearsal.wizard.reviewOwnSteps", { count: draft.steps.length })
                    : t("incidents.rehearsal.wizard.reviewProposedSteps", { kind: t(kindName[draft.kind]) })}
                </dd>
              </div>
            </dl>
            <p className="text-sm text-muted-foreground">
              {scenario ? t("incidents.rehearsal.wizard.revisesNote", { revision: scenario.revision + 1 }) : t("incidents.rehearsal.wizard.savesNote")}
            </p>
            {error ? <ErrorState title={t("incidents.rehearsal.wizard.refused")}>{error}</ErrorState> : null}
            <div>
              <Button type="button" loading={busy} disabled={busy} onClick={() => void save()}>
                {scenario ? t("incidents.rehearsal.wizard.saveRevision") : t("incidents.rehearsal.wizard.save")}
              </Button>
            </div>
          </div>
        ) : null}
      </StepShell>
      <div>
        <Button type="button" variant="ghost" onClick={onCancel} disabled={busy}>
          {t("incidents.rehearsal.wizard.cancel")}
        </Button>
      </div>
    </div>
  );
}

function RosterSelect({
  label,
  help,
  value,
  onChange,
  options,
  loading,
  failed,
}: {
  label: string;
  help?: string;
  value: string;
  onChange: (value: string) => void;
  options: Array<{ value: string; label: string }>;
  loading: boolean;
  failed: boolean;
}) {
  const { t } = useTranslation();
  return (
    <Field label={label} description={failed ? t("incidents.rehearsal.wizard.rosterFailed") : help}>
      {(control) => (
        <Select {...control} value={value} disabled={loading || failed} onChange={(event) => onChange(event.target.value)}>
          <option value="">{loading ? t("incidents.rehearsal.wizard.loadingRoster") : t("incidents.rehearsal.wizard.choose")}</option>
          {options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </Select>
      )}
    </Field>
  );
}
