import { useEffect, useRef, useState } from "react";
import { useForm, useFieldArray, useWatch } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { useAuth } from "@/auth/AuthProvider";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useTranslation } from "@/i18n/I18nProvider";
import { hasPermission } from "@/lib/access";
import { api, type Me } from "@/lib/api";
import { newIdempotencyKey } from "@/lib/apiTransport";
import {
  rings,
  canCancel,
  controlAction,
  reviewTag,
  resumeRing,
  assignmentReadback,
  autoReadback,
  rolloutInput,
  startRequest,
  days,
  type RolloutAgent,
  type RolloutSnapshot,
} from "./agentRolloutReview";
import { RolloutMachines } from "./AgentRolloutMachines";
import { rolloutWords } from "./agentRolloutWords";

const placement = z.object({ agent_id: z.string().min(1), ring: z.enum([...rings, ""]) });
const automatic = z.object({ canary_count: z.number().int().min(1), early_percent: z.number().int().min(1).max(90) });
type Command =
  | { kind: "assign"; input: z.infer<typeof placement>; name: string; before: string }
  | { kind: "auto"; input: z.infer<typeof automatic>; count: number }
  | { kind: "start"; input: z.infer<typeof rolloutInput> }
  | { kind: "pause" | "resume" | "cancel" | "back"; revision: string };

type Props = { campaign: RolloutSnapshot; agents: RolloutAgent[]; reload: (verified?: boolean) => void };
type Editor = "assign" | "auto" | "start";
type Decision = { command: Command; key: string };

export function AgentRollout(props: Props) {
  const { user, loading, preview } = useAuth();
  if (loading || preview || !user?.subject || !user.tenant_id || !hasPermission(user, "agents:read")) return null;
  const scope = JSON.stringify([
    user.tenant_id,
    user.subject,
    user.signed_in_at,
    user.permissions,
    reviewTag(props.campaign),
    props.agents.map((a) => [a.id, a.name, a.status, a.upgrade_ring]),
  ]);
  return <RolloutPanel key={scope} {...props} user={user} />;
}

function RolloutPanel({ campaign: c, agents, reload, user }: Props & { user: Me }) {
  const { t } = useTranslation();
  const words = rolloutWords(t);
  const [form, setForm] = useState<Editor | null>(null);
  const [review, setReview] = useState<Decision | null>(null);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null);
  const lock = useRef<AbortController | null>(null);
  useEffect(() => () => lock.current?.abort(), []);
  const canManage = hasPermission(user, "agents:relay.grant");
  const canPause = hasPermission(user, "agents:write");
  const control = controlAction(c),
    ring = resumeRing(c);
  const allowPlacement = canManage && (!c.active || control === "resume");
  const members = agents.filter((a) => a.status !== "offboarded" && a.name && typeof a.upgrade_ring === "string");
  const count = typeof c.rings.unassigned === "number" ? c.rings.unassigned : 0;
  const open = (choice: Editor | null) => {
    setReview(null);
    setForm(choice);
    setFeedback(null);
  };
  const prepare = (command: Command) => setReview({ command, key: newIdempotencyKey() });
  async function commit() {
    if (!review || lock.current) return;
    const controller = new AbortController();
    lock.current = controller;
    setBusy(true);
    try {
      const result = await applyRollout(c, review, user, controller.signal);
      if (controller.signal.aborted) return;
      if (result === "verified") {
        setFeedback({ ok: true, text: t("agents.rollout.verified") });
        reload(true);
      } else setFeedback({ ok: false, text: t(result === "changed" ? "agents.rollout.changed" : "agents.rollout.unverified") });
    } catch {
      if (!controller.signal.aborted) setFeedback({ ok: false, text: t("agents.rollout.unverified") });
    } finally {
      if (!controller.signal.aborted) {
        setBusy(false);
        setReview(null);
        setForm(null);
        lock.current = null;
      }
    }
  }
  return (
    <section className="mt-4 grid gap-3 rounded-control border border-border p-4 text-sm" aria-labelledby="rollout-heading">
      <h2 className="text-title font-semibold" id="rollout-heading">
        {t("agents.rollout.title")}
      </h2>
      {c.active && (
        <>
          <p className="break-words">
            {t("agents.rollout.active", { id: c.id ?? "—", state: words.status(c.status), target: c.target_version ?? "—", ring: words.ring(ring) })}
          </p>
          <p>
            {typeof c.observe_only !== "boolean"
              ? t("agents.rollout.unknown")
              : c.observe_only
                ? t("agents.rollout.observeHelp")
                : t("agents.rollout.dispatchHelp")}
          </p>
          <p>{t("agents.rollout.round", { round: String(c.dispatch_round ?? 0), ring: words.ring(c.dispatched_ring), soak: String(c.soak_seconds ?? "—") })}</p>
          {c.reason && <p className="whitespace-pre-wrap break-words">{c.reason}</p>}
          {c.functional_checks ? (
            <p>
              {t("agents.rollout.checks", {
                passed: String(c.functional_checks.passed),
                pending: String(c.functional_checks.pending),
                failed: String(c.functional_checks.failed),
              })}
            </p>
          ) : (
            <p>{t("agents.rollout.noChecks")}</p>
          )}
          {!control && (canManage || canPause) && <p>{t("agents.rollout.unknown")}</p>}
        </>
      )}
      <RolloutMachines campaign={c} />
      {feedback && <p role={feedback.ok ? "status" : "alert"}>{feedback.text}</p>}
      {feedback && !feedback.ok && (
        <Button type="button" variant="outline" onClick={() => reload()}>
          {t("agents.design.refreshDiagnostics")}
        </Button>
      )}
      {!review && !form && !feedback && (
        <div className="flex flex-wrap gap-2">
          {control && c.review_revision && ((control === "pause" && canPause) || (control === "resume" && canManage)) && (
            <Button type="button" variant="outline" onClick={() => prepare({ kind: control, revision: c.review_revision! })}>
              {t(control === "pause" ? "agents.rollout.pause" : "agents.rollout.resume")}
            </Button>
          )}
          {canCancel(c) && c.review_revision && canPause && (
            <Button type="button" variant="outline" onClick={() => prepare({ kind: "cancel", revision: c.review_revision! })}>
              {t("agents.rollout.cancelReview")}
            </Button>
          )}
          {canManage && c.previous_version && c.review_revision && (
            <Button type="button" variant="outline" onClick={() => prepare({ kind: "back", revision: c.review_revision! })}>
              {t("agents.rollout.back", { version: c.previous_version })}
            </Button>
          )}
          {allowPlacement && (
            <>
              {members.length > 0 && (
                <Button type="button" variant="outline" onClick={() => open("assign")}>
                  {t("agents.rollout.assign")}
                </Button>
              )}
              {count >= 3 && (
                <Button type="button" variant="outline" onClick={() => open("auto")}>
                  {t("agents.rollout.auto")}
                </Button>
              )}
              {!c.active && (
                <Button type="button" onClick={() => open("start")}>
                  {t("agents.rollout.start")}
                </Button>
              )}
            </>
          )}
        </div>
      )}
      {allowPlacement && !review && !form && <p>{t("agents.rollout.shape", { count: String(count) })}</p>}
      {form && !review && (
        <>
          {form === "start" && <StartRollout prepare={prepare} releases={c.releases ?? []} />}
          {form === "assign" && <PlaceAgent prepare={prepare} members={members} />}
          {form === "auto" && <AutoPlace prepare={prepare} count={count} />}
        </>
      )}
      {review && (
        <>
          <h3 className="font-semibold">{t("agents.rollout.review")}</h3>
          <ReviewDetails command={review.command} campaign={c} />
          <Button type="button" disabled={busy} onClick={() => void commit()}>
            {t("agents.rollout.confirm")}
          </Button>
        </>
      )}
      {(review || form) && (
        <Button type="button" disabled={busy} variant="outline" onClick={() => open(null)}>
          {t("agents.rollout.cancel")}
        </Button>
      )}
    </section>
  );
}

async function applyRollout(c: RolloutSnapshot, { command: cmd, key }: Decision, account: Me, signal: AbortSignal) {
  const latest: RolloutSnapshot = await api.agentUpgradeCampaign();
  if (signal.aborted || reviewTag(c) !== reviewTag(latest)) return "changed";
  switch (cmd.kind) {
    case "assign": {
      const prior = await api.agents(cmd.name);
      if (signal.aborted || !assignmentReadback({ ...cmd.input, ring: cmd.before as typeof cmd.input.ring }, cmd.name, prior)) return "changed";
      const ack = await api.assignAgentUpgradeRing(cmd.input, key, account, signal);
      if (signal.aborted || ack.agent_id !== cmd.input.agent_id || ack.ring !== cmd.input.ring) return "unverified";
      return assignmentReadback(cmd.input, cmd.name, await api.agents(cmd.name)) ? "verified" : "unverified";
    }
    case "auto": {
      const ack = await api.autoAssignAgentUpgradeRings(cmd.input, key, account, signal);
      if (signal.aborted || !autoReadback(cmd.input, ack, cmd.count)) return "unverified";
      const after = await api.agentUpgradeCampaign();
      const increases = { canary: ack.canary.length, early: ack.early_count, broad: ack.broad_count };
      if (
        after.active !== c.active ||
        after.id !== c.id ||
        after.status !== c.status ||
        Number(after.rings.unassigned ?? 0) !== 0 ||
        rings.some((r) => Number(after.rings[r]) !== Number(c.rings[r] ?? 0) + increases[r])
      )
        return "unverified";
      // Check each named canary in series. A task's accepted count is not proof
      // of where any particular member was placed.
      for (const member of ack.canary) {
        if (signal.aborted || !assignmentReadback({ agent_id: member.agent_id, ring: "canary" }, member.name, await api.agents(member.name)))
          return "unverified";
      }
      return "verified";
    }
    case "start": {
      const input = startRequest(cmd.input);
      const target = input.release ?? input.target_version;
      const receipt = await api.openAgentUpgradeCampaign(input, key, account, signal);
      const matches = (out: RolloutSnapshot) =>
        out.active &&
        out.id &&
        out.id === receipt.id &&
        out.target_version === target &&
        out.observe_only === (cmd.input.mode === "observe") &&
        out.soak_seconds === input.soak_seconds;
      if (signal.aborted || !matches(receipt)) return "unverified";
      return matches(await api.agentUpgradeCampaign()) ? "verified" : "unverified";
    }
    case "back": {
      if (cmd.revision !== latest.review_revision) return "changed";
      const receipt = await api.openAgentUpgradeCampaign({ go_back: true, expected_revision: cmd.revision }, key, account, signal);
      const matches = (out: RolloutSnapshot) => out.active && out.id === receipt.id && out.id !== c.id && out.target_version === c.previous_version;
      if (signal.aborted || !matches(receipt)) return "unverified";
      return matches(await api.agentUpgradeCampaign()) ? "verified" : "unverified";
    }
    case "cancel": {
      if (!canCancel(latest) || cmd.revision !== latest.review_revision) return "changed";
      const ack = await api.cancelAgentUpgradeCampaign(cmd.revision, key, account, signal);
      if (signal.aborted || ack.active || ack.status !== "cancelled") return "unverified";
      return (await api.agentUpgradeCampaign()).active ? "unverified" : "verified";
    }
    case "pause":
    case "resume": {
      if (cmd.kind !== controlAction(latest) || cmd.revision !== latest.review_revision) return "changed";
      const ack = await (cmd.kind === "pause" ? api.pauseAgentUpgradeCampaign : api.resumeAgentUpgradeCampaign)(cmd.revision, key, account, signal);
      const matches = (out: RolloutSnapshot) =>
        out.active &&
        out.id === c.id &&
        out.target_version === c.target_version &&
        out.status === (cmd.kind === "pause" ? "paused" : "running") &&
        (out.current_ring ?? "") === (cmd.kind === "pause" ? (c.current_ring ?? "") : resumeRing(c)) &&
        out.observe_only === c.observe_only;
      if (signal.aborted || !matches(ack)) return "unverified";
      return matches(await api.agentUpgradeCampaign()) ? "verified" : "unverified";
    }
  }
}

function ReviewDetails({ command: cmd, campaign: c }: { command: Command; campaign: RolloutSnapshot }) {
  const { t } = useTranslation();
  const words = rolloutWords(t);
  switch (cmd.kind) {
    case "assign":
      return (
        <p>
          {t("agents.rollout.agentPlan", {
            name: cmd.name,
            id: cmd.input.agent_id,
            from: cmd.before ? words.ring(cmd.before) : t("agents.rollout.unassigned"),
            to: cmd.input.ring ? words.ring(cmd.input.ring) : t("agents.rollout.unassigned"),
          })}
        </p>
      );
    case "auto":
      return (
        <p>{t("agents.rollout.autoPlan", { count: String(cmd.count), canary: String(cmd.input.canary_count), early: String(cmd.input.early_percent) })}</p>
      );
    case "cancel":
      return <p>{t("agents.rollout.cancelPlan")}</p>;
    case "back":
      return <p>{t("agents.rollout.backPlan", { version: c.previous_version ?? "—", target: c.target_version ?? "—" })}</p>;
    case "pause":
      return <p>{t("agents.rollout.pausePlan", { ring: words.ring(resumeRing(c)) })}</p>;
    case "resume":
      return <p>{t("agents.rollout.resumePlan", { ring: words.ring(resumeRing(c)) })}</p>;
    case "start":
      return (
        <>
          <p>
            {t("agents.rollout.startPlan", {
              target: cmd.input.mode === "release" ? cmd.input.release : cmd.input.target_version,
              soak: String(cmd.input.soak_seconds),
            })}
          </p>
          <p>{t(cmd.input.mode === "observe" ? "agents.rollout.observeHelp" : "agents.rollout.dispatchHelp")}</p>
          <p>{t("agents.rollout.pacePlan", { batch: String(cmd.input.batch_size || 50) })}</p>
          {cmd.input.windows.length > 0 && <p>{t("agents.rollout.windowsPlan")}</p>}
          {cmd.input.windows.map((window, i) => (
            <p key={i}>
              {t("agents.rollout.windowPlan", {
                days: window.days.map((day) => words.day(day)).join(", "),
                start: window.start,
                minutes: String(window.minutes),
              })}
            </p>
          ))}
          {cmd.input.artifacts.map((build) => (
            <p key={build.os + "/" + build.arch} className="break-all font-mono text-xs">
              {build.os}/{build.arch} · {build.url} · {build.sha256} · {build.signature}
            </p>
          ))}
        </>
      );
  }
}

type Prepare = { prepare: (command: Command) => void };
function PlaceAgent({ members, prepare }: Prepare & { members: RolloutAgent[] }) {
  const { t } = useTranslation();
  const words = rolloutWords(t);
  const {
    register,
    handleSubmit,
    formState: { errors },
    setError,
  } = useForm<z.infer<typeof placement>>({ resolver: zodResolver(placement) });
  return (
    <form
      noValidate
      className="grid gap-3"
      onSubmit={handleSubmit((input) => {
        const member = members.find((a) => a.id === input.agent_id);
        if (!member?.name || typeof member.upgrade_ring !== "string" || member.upgrade_ring === input.ring) {
          setError("ring", { type: "conflict" });
          return;
        }
        prepare({ kind: "assign", name: member.name, input, before: member.upgrade_ring });
      })}
    >
      <label>
        {t("agents.rollout.agent")}
        <Select {...register("agent_id")}>
          <option value="">{t("agents.rollout.choose")}</option>
          {members.map((a) => (
            <option key={a.id} value={a.id}>
              {a.name} · {a.id} · {a.upgrade_ring ? words.ring(a.upgrade_ring) : t("agents.rollout.unassigned")}
            </option>
          ))}
        </Select>
      </label>
      <label>
        {t("agents.rollout.ring")}
        <Select {...register("ring")}>
          {rings.map((value) => (
            <option key={value} value={value}>
              {words.ring(value)}
            </option>
          ))}
          <option value="">{t("agents.rollout.unassigned")}</option>
        </Select>
      </label>
      {Object.keys(errors).length > 0 && <p role="alert">{t("agents.rollout.agentError")}</p>}
      <Button type="submit">{t("agents.rollout.placeReview")}</Button>
    </form>
  );
}
function AutoPlace({ count, prepare }: Prepare & { count: number }) {
  const { t } = useTranslation();
  const {
    register,
    handleSubmit,
    formState: { errors },
    setError,
  } = useForm<z.infer<typeof automatic>>({ resolver: zodResolver(automatic), defaultValues: { canary_count: 1, early_percent: 10 } });
  return (
    <form
      noValidate
      className="grid gap-3"
      onSubmit={handleSubmit((input) => {
        if (input.canary_count > count - 2) {
          setError("canary_count", { type: "range" });
          return;
        }
        prepare({ kind: "auto", input, count });
      })}
    >
      <label>
        {t("agents.rollout.canaries")}
        <Input type="number" min="1" max={count - 2} {...register("canary_count", { valueAsNumber: true })} />
      </label>
      <label>
        {t("agents.rollout.percent")}
        <Input type="number" min="1" max="90" {...register("early_percent", { valueAsNumber: true })} />
      </label>
      {Object.keys(errors).length > 0 && <p role="alert">{t("agents.rollout.autoError")}</p>}
      <Button type="submit">{t("agents.rollout.placeReview")}</Button>
    </form>
  );
}

const blankBuild = { os: "", arch: "", url: "", signature: "", sha256: "" };
function StartRollout({ prepare, releases }: Prepare & { releases: string[] }) {
  const { t } = useTranslation();
  const {
    register,
    handleSubmit,
    formState: { errors },
    control,
  } = useForm<z.infer<typeof rolloutInput>>({
    resolver: zodResolver(rolloutInput),
    defaultValues: {
      mode: "observe",
      artifacts: [],
      soak_seconds: 0,
      target_version: "",
      release: "",
      batch_size: 0,
      windows: [],
    },
  });
  const { fields, append, remove, replace } = useFieldArray({ control, name: "artifacts" });
  const mode = useWatch({ control, name: "mode" });
  const windows = useFieldArray({ control, name: "windows" });
  const words = rolloutWords(t);
  return (
    <form noValidate className="grid gap-3" onSubmit={handleSubmit((input) => prepare({ kind: "start", input }))}>
      {mode === "release" ? (
        <label>
          {t("agents.rollout.release")}
          <Select {...register("release")} aria-invalid={!!errors.release}>
            <option value="">{t("agents.rollout.choose")}</option>
            {releases.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </Select>
        </label>
      ) : (
        <label>
          {t("agents.rollout.target")}
          <Input {...register("target_version")} aria-invalid={!!errors.target_version} />
        </label>
      )}
      {(errors.target_version || errors.release) && <p role="alert">{t("agents.rollout.targetError")}</p>}
      <label>
        {t("agents.rollout.soak")}
        <Input type="number" min="0" max="604800" aria-invalid={!!errors.soak_seconds} {...register("soak_seconds", { valueAsNumber: true })} />
      </label>
      {errors.soak_seconds && <p role="alert">{t("agents.rollout.soakError")}</p>}
      <label>
        {t("agents.rollout.mode")}
        <Select {...register("mode", { onChange: (e) => replace(e.target.value === "dispatch" ? [blankBuild] : []) })}>
          <option value="observe">{t("agents.rollout.observe")}</option>
          <option value="dispatch">{t("agents.rollout.dispatch")}</option>
          {releases.length > 0 && <option value="release">{t("agents.rollout.official")}</option>}
        </Select>
      </label>
      <p>{t(mode === "observe" ? "agents.rollout.observeHelp" : "agents.rollout.dispatchHelp")}</p>
      <label>
        {t("agents.rollout.batch")}
        <Input type="number" min="0" max="1000" aria-invalid={!!errors.batch_size} {...register("batch_size", { valueAsNumber: true })} />
      </label>
      {windows.fields.length === 0 && <p>{t("agents.rollout.windowNone")}</p>}
      {windows.fields.map((field, i) => (
        <fieldset className="grid gap-2 border border-border p-3" key={field.id}>
          <legend>{t("agents.rollout.windowLegend", { number: String(i + 1) })}</legend>
          <fieldset className="flex flex-wrap gap-3" aria-invalid={!!errors.windows?.[i]?.days}>
            <legend>{t("agents.rollout.windowDays")}</legend>
            {days.map((day) => (
              <label key={day} className="flex items-center gap-1">
                <Checkbox value={day} {...register(`windows.${i}.days`)} />
                {words.day(day)}
              </label>
            ))}
          </fieldset>
          <label>
            {t("agents.rollout.windowStart")}
            <Input aria-invalid={!!errors.windows?.[i]?.start} {...register(`windows.${i}.start`)} />
          </label>
          <label>
            {t("agents.rollout.windowMinutes")}
            <Input
              type="number"
              min="15"
              max="1440"
              aria-invalid={!!errors.windows?.[i]?.minutes}
              {...register(`windows.${i}.minutes`, { valueAsNumber: true })}
            />
          </label>
          <Button variant="outline" type="button" onClick={() => windows.remove(i)}>
            {t("agents.rollout.windowRemove")}
          </Button>
        </fieldset>
      ))}
      {windows.fields.length < 14 && (
        <Button variant="outline" type="button" onClick={() => windows.append({ days: [], start: "", minutes: 240 })}>
          {t("agents.rollout.windowAdd")}
        </Button>
      )}
      {(errors.batch_size || errors.windows) && <p role="alert">{t("agents.rollout.paceError")}</p>}
      {mode === "dispatch" && (
        <>
          <p>{t("agents.rollout.buildHelp")}</p>
          {fields.map((field, i) => (
            <fieldset className="grid gap-2 border border-border p-3" key={field.id}>
              <legend>{t("agents.rollout.build", { number: String(i + 1) })}</legend>
              {(["os", "arch", "url", "sha256", "signature"] as const).map((name) => (
                <label key={name}>
                  {t(`agents.rollout.${name}`)}
                  <Input autoComplete="off" spellCheck={false} aria-invalid={!!errors.artifacts?.[i]?.[name]} {...register(`artifacts.${i}.${name}`)} />
                </label>
              ))}
              {fields.length > 1 && (
                <Button variant="outline" type="button" onClick={() => remove(i)}>
                  {t("agents.rollout.remove")}
                </Button>
              )}
            </fieldset>
          ))}
          <Button variant="outline" type="button" onClick={() => append(blankBuild)}>
            {t("agents.rollout.add")}
          </Button>
          {errors.artifacts && <p role="alert">{t("agents.rollout.artifactError")}</p>}
        </>
      )}
      <Button type="submit">{t("agents.rollout.startReview")}</Button>
    </form>
  );
}
