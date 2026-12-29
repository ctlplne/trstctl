import { ExternalCAStatus } from "@/components/ExternalCAStatus";
import { useExternalCAChoices } from "@/lib/useExternalCAChoices";
import { SourceRouteSummary } from "./SourceRouteSummary";
import { useState } from "react";
import { Link } from "react-router-dom";
import { useForm, useFieldArray, useWatch } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { StepShell } from "@/components/wizard/StepShell";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type Me } from "@/lib/api";
import { hasPermission } from "@/lib/access";
import { useApiQuery } from "@/lib/query";
import { decodeIssuer, encodeIssuer, endpointIssuers, sourceLabel } from "@/lib/endpointIssuers";
import type { EndpointIssuer, SwitchingImportRowList, SwitchingWavePreview, SwitchingWaveRequest } from "@/lib/api-types.gen";

export function HandoffForm({
  user,
  scope,
  rows,
  busy,
  review,
  onPreview,
  onEdit,
  onApply,
  onClose,
}: {
  user: Me;
  scope: readonly [string, string, string];
  rows: SwitchingImportRowList["items"];
  busy: boolean;
  review: SwitchingWavePreview | null;
  onPreview: (input: SwitchingWaveRequest & { issuer: Pick<EndpointIssuer, "source" | "id"> }) => Promise<void>;
  onEdit: () => void;
  onApply: () => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [step, setStep] = useState(0);
  const init = (signal: AbortSignal) => ({ headers: { "X-Tenant-ID": user.tenant_id }, signal });
  const targets = useApiQuery(["handoff-targets", ...scope], ({ signal }) => api.connectorTargets(init(signal)), { retry: false });
  const canReadCA = hasPermission(user, "issuers:read"),
    canReadProfile = hasPermission(user, "profiles:read");
  const external = useExternalCAChoices(["handoff", ...scope], { tenant: user.tenant_id, enabled: canReadCA });
  const privateCAs = useApiQuery(["handoff-private-cas", ...scope], ({ signal }) => api.caAuthorities(init(signal)), { retry: false, enabled: canReadCA });
  const profiles = useApiQuery(["handoff-profiles", ...scope], ({ signal }) => api.profiles(init(signal)), { retry: false, enabled: canReadProfile });
  const issuers = endpointIssuers(external.items, privateCAs.error ? [] : (privateCAs.data?.items ?? []));
  const staleReview = review?.issuer?.source === "external" && !external.items.some((item) => item.id === review.issuer?.id && item.status === "available");
  const choices = rows.filter((row) => row.outcome === "mapped" || row.outcome === "mapped_with_gaps");
  const required = z.string().trim().min(1, t("certHandoff.required"));
  const schema = z.object({
    name: required.refine((value) => new TextEncoder().encode(value).length <= 200, t("certHandoff.nameError")),
    assignments: z
      .array(z.object({ row: required, target: required, profile: z.string().trim() }))
      .min(1)
      .max(100)
      .refine(
        (items) => new Set(items.map((item) => item.row)).size === items.length && new Set(items.map((item) => item.target)).size === items.length,
        t("certHandoff.dup"),
      ),
    issuer: required,
  });
  const {
    control,
    register,
    trigger,
    handleSubmit,
    formState: { errors },
  } = useForm<z.infer<typeof schema>>({
    resolver: zodResolver(schema),
    defaultValues: { name: "", issuer: "", assignments: [{ row: "", target: "", profile: "" }] },
  });
  const { fields, append, remove } = useFieldArray({ control, name: "assignments" });
  const selected = useWatch({ control, name: "assignments" });
  const stages = [
    { id: "assign", label: t("certHandoff.setup"), description: t("certHandoff.setupHelp") },
    { id: "policy", label: t("certHandoff.policy"), description: t("certHandoff.policyHelp") },
    { id: "review", label: t("certHandoff.review"), description: t("certHandoff.reviewHelp") },
  ];
  const next =
    step === 0
      ? async () => {
          if (await trigger(["name", "assignments"])) setStep(1);
        }
      : handleSubmit(async (values) => {
          const issuer = decodeIssuer(values.issuer);
          if (!issuer || !issuers.some((i) => i.available && encodeIssuer(i) === values.issuer)) return;
          await onPreview({
            name: values.name,
            issuer,
            assignments: values.assignments.map((a) => ({ row_number: Number(a.row), target_id: a.target, ...(a.profile ? { profile_name: a.profile } : {}) })),
          });
        });
  return (
    <div className="grid gap-2">
      <StepShell
        steps={stages}
        currentIndex={review ? 2 : step}
        progressLabel={t("certHandoff.scope")}
        onPrevious={busy ? undefined : review ? onEdit : step > 0 ? () => setStep(0) : undefined}
        onNext={review ? undefined : () => void next()}
        nextDisabled={busy || (step === 0 && !choices.length && !selected.some((item) => item.row))}
        nextLabel={step === 1 ? t("certHandoff.preview") : undefined}
      >
        <div className="grid gap-3">
          {review ? (
            <>
              <p>
                {review.name} · {t("certHandoff.issuer")} · {review.issuer?.name || review.issuer?.id}
              </p>
              {review.excluded.map((r, index) => (
                <p key={index}>{t("certHandoff.excluded", { row: r.row_number, reason: r.reason })}</p>
              ))}
              {review.excluded.some((r) => r.code === "control_plane_keygen_off") && hasPermission(user, "access:read") && (
                <Link to="/admin/system#keygen-heading" target="_blank" rel="noopener noreferrer">
                  {t("identities.lifecycle.keygenPlatformLink")}
                </Link>
              )}
              {review.rows.map((r) => (
                <dl key={r.row_number} className="grid gap-1 border-t border-border py-2">
                  <dt>{t("certImport.row", { row: r.row_number })}</dt>
                  <dd>{r.common_name}</dd>
                  {r.dns_names?.length > 1 && (
                    <>
                      <dt>{t("certHandoff.names")}</dt>
                      <dd>{r.dns_names.join(", ")}</dd>
                    </>
                  )}
                  {r.source_route && (
                    <>
                      <dt>{t("certHandoff.sourceRoute")}</dt>
                      <dd>
                        <SourceRouteSummary route={r.source_route} />
                      </dd>
                    </>
                  )}
                  <dt>{t("certHandoff.owner")}</dt>
                  <dd>{r.owner_id}</dd>
                  <dt>{t("certHandoff.target")}</dt>
                  <dd>
                    {r.target.name} · {r.target.connector}
                  </dd>
                  <dt>{t("certHandoff.keySource")}</dt>
                  <dd>
                    {r.key_origin === "host_agent"
                      ? t("certHandoff.hostKey")
                      : r.key_origin === "appliance"
                        ? t("certHandoff.applianceKey")
                        : r.key_origin === "control_plane"
                          ? t("certHandoff.controlKey")
                          : r.key_origin}
                  </dd>
                  {r.proposed_profile && (
                    <>
                      <dt>{t("certHandoff.proposed")}</dt>
                      <dd>{r.proposed_profile}</dd>
                    </>
                  )}
                  <dt>{t("certHandoff.profile")}</dt>
                  <dd>
                    {r.issuance.profile_name
                      ? t("connectors.binding.profileVersion", { name: r.issuance.profile_name, version: r.issuance.profile_version ?? 0 })
                      : t("connectors.binding.defaultProfile")}
                  </dd>
                  <dt>{t("certHandoff.lifetime")}</dt>
                  <dd>{r.issuance.effective_ttl_seconds}</dd>
                  <dt>{t("certHandoff.approvalLabel")}</dt>
                  <dd>{t(r.approval_required ? "certHandoff.approval" : "certHandoff.noApproval")}</dd>
                  {r.cutover_approval_required != null && (
                    <>
                      <dt>{t("certHandoff.sourceApproval")}</dt>
                      <dd>{t(r.cutover_approval_required ? "certImport.sourceApprovalRequired" : "certImport.sourceApprovalOptional")}</dd>
                    </>
                  )}
                </dl>
              ))}
              {review.stop_renewing.length > 0 && (
                <div>
                  {t("certHandoff.stop")}
                  <ul>
                    {review.stop_renewing.map((fp) => (
                      <li key={fp}>
                        <code className="break-all">{fp}</code>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {staleReview && external.state !== "loading" && <p role="alert">{t("externalChoices.changed")}</p>}
              <Button type="button" disabled={busy || staleReview || review.rows.length === 0} onClick={onApply}>
                {t("certHandoff.apply")}
              </Button>
            </>
          ) : step === 0 ? (
            <>
              <Field label={t("certHandoff.name")} required error={errors.name?.message}>
                {(props) => <Input {...props} {...register("name")} />}
              </Field>
              {!choices.length && <p>{t("certHandoff.noRows")}</p>}
              {!targets.error && targets.data && !targets.data.items.some((target) => target.enabled) && (
                <div className="grid gap-1">
                  <p>{t("certHandoff.noTargets")}</p>
                  <Link to="/connectors" target="_blank" rel="noopener noreferrer">
                    {t("certHandoff.configure")}
                  </Link>
                  <Button type="button" variant="outline" onClick={targets.refetch}>
                    {t("certHandoff.reloadTargets")}
                  </Button>
                </div>
              )}
              {targets.error && (
                <p role="alert">
                  {targets.error}{" "}
                  <Button type="button" onClick={targets.refetch}>
                    {t("certImport.retry")}
                  </Button>
                </p>
              )}
              {fields.map((f, i) => (
                <fieldset key={f.id} className="grid gap-2 border-t border-border py-2">
                  <Field label={t("certHandoff.row")} required error={errors.assignments?.[i]?.row?.message}>
                    {(props) => (
                      <Select {...props} {...register(`assignments.${i}.row` as const)}>
                        <option value="">{t("certHandoff.choose")}</option>
                        {selected[i]?.row && !choices.some((row) => String(row.row_number) === selected[i]?.row) && (
                          <option value={selected[i]?.row}>{t("certImport.row", { row: selected[i]!.row })}</option>
                        )}
                        {choices.map((row) => (
                          <option key={row.row_number} value={row.row_number}>
                            {t("certImport.row", { row: row.row_number })} · {row.common_name || row.fingerprint_sha256}
                          </option>
                        ))}
                      </Select>
                    )}
                  </Field>
                  <SourceRouteSummary route={choices.find((row) => String(row.row_number) === selected[i]?.row)?.source_route} />
                  <Field label={t("certHandoff.target")} required error={errors.assignments?.[i]?.target?.message}>
                    {(props) => (
                      <Select {...props} {...register(`assignments.${i}.target` as const)}>
                        <option value="">{t("certHandoff.choose")}</option>
                        {!targets.error &&
                          targets.data?.items.map((target) => (
                            <option key={target.id} value={target.id} disabled={!target.enabled}>
                              {target.name} · {target.connector}
                            </option>
                          ))}
                      </Select>
                    )}
                  </Field>
                  {canReadProfile && (
                    <Field label={t("certHandoff.profile")}>
                      {(props) => (
                        <Select {...props} {...register(`assignments.${i}.profile` as const)}>
                          <option value="">{t("certHandoff.useDefault")}</option>
                          {!profiles.error &&
                            profiles.data
                              ?.filter((profile) => profile.active)
                              .map((profile) => (
                                <option key={profile.id} value={profile.name}>
                                  {profile.name}
                                </option>
                              ))}
                        </Select>
                      )}
                    </Field>
                  )}
                  {fields.length > 1 && (
                    <Button type="button" variant="outline" onClick={() => remove(i)}>
                      {t("certHandoff.remove")}
                    </Button>
                  )}
                </fieldset>
              ))}
              {errors.assignments?.root?.message && <p role="alert">{errors.assignments.root.message}</p>}
              {errors.assignments?.message && <p role="alert">{errors.assignments.message}</p>}
              {profiles.error && (
                <p role="alert">
                  {profiles.error}{" "}
                  <Button type="button" onClick={profiles.refetch}>
                    {t("certImport.retry")}
                  </Button>
                </p>
              )}
              {!canReadProfile && <p>{t("certHandoff.profilePerm")}</p>}
              {fields.length < 100 && choices.some((row) => !selected.some((value) => value.row === String(row.row_number))) && (
                <Button type="button" variant="outline" onClick={() => append({ row: "", target: "", profile: "" })}>
                  {t("certHandoff.add")}
                </Button>
              )}
            </>
          ) : (
            <>
              {!canReadCA && <p>{t("certHandoff.noSource")}</p>}
              {canReadCA && <ExternalCAStatus choices={external} />}
              {canReadCA && privateCAs.error && (
                <p role="alert">
                  {privateCAs.error}{" "}
                  <Button type="button" onClick={privateCAs.refetch}>
                    {t("certImport.retry")}
                  </Button>
                </p>
              )}
              <Field label={t("certHandoff.issuer")} required error={errors.issuer?.message}>
                {(props) => (
                  <Select {...props} {...register("issuer")} disabled={busy}>
                    <option value="">{t("certHandoff.choose")}</option>
                    {issuers.map((ca) => (
                      <option key={encodeIssuer(ca)} value={encodeIssuer(ca)} disabled={!ca.available}>
                        {sourceLabel(ca.source, t)} · {ca.name || ca.id}
                      </option>
                    ))}
                  </Select>
                )}
              </Field>
            </>
          )}
        </div>
      </StepShell>
      <Button type="button" variant="outline" disabled={busy} onClick={onClose}>
        {t("certHandoff.close")}
      </Button>
    </div>
  );
}
