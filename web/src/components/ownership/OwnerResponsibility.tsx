import { useState } from "react";
import { api, type OwnerResponsibility as Responsibility } from "@/lib/api";
import { useAuth } from "@/auth/AuthProvider";
import { hasPermission } from "@/lib/access";
import { newIdempotencyKey } from "@/lib/apiTransport";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { useToast } from "@/components/ToastProvider";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { useTranslation } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";

type Person = Responsibility["people"][number];

/** The standing of an owner record, as one word for a list or a badge. */
export function acceptanceKey(state: string | undefined): MessageKey {
  return `owners.role.acceptance.${state === "accepted" || state === "not_answered" || state === "declined" || state === "offboarded" ? state : "not_asked"}` as MessageKey;
}

/** Who an owner record asks to accept responsibility, what each answered, and why anybody
 * cannot be asked. The person who is named answers here; nobody answers for somebody else. */
export function OwnerResponsibility({ ownerID }: { ownerID: string }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const canAsk = !!user && hasPermission(user, "owners:write");
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const query = useApiQuery(["owner-responsibility", ownerID], () => api.ownerResponsibility(ownerID));
  const data = query.data;
  async function refresh() {
    await queryClient.invalidateQueries({ queryKey: ["owner-responsibility", ownerID] });
    void queryClient.invalidateQueries({ queryKey: ["owners"] });
    void queryClient.invalidateQueries({ queryKey: ["owner-role-requests"] });
  }
  async function askAll() {
    setBusy(true);
    setError(null);
    try {
      const result = await api.askOwnerRoles(ownerID, newIdempotencyKey());
      toast({ kind: "success", title: t("owners.role.askedCount", { count: String(result.asked) }) });
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }
  if (query.error) return <p className="text-sm text-risk-critical">{t("owners.role.unavailable")}</p>;
  if (!data) return null;
  const unanswered = data.people.some((p) => p.state === "not_asked" || p.state === "not_answered");
  return (
    <section className="grid gap-2 rounded-control border border-border bg-muted/20 p-3 text-sm" aria-label={t("owners.role.heading")}>
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <p className="font-medium">{t("owners.role.heading")}</p>
        {data.assets > 0 && <span className="text-muted-foreground">{t("owners.role.assets", { count: String(data.assets) })}</span>}
      </div>
      <ul className="grid gap-2">
        {data.people.map((person) => (
          <PersonRow key={`${person.role}/${person.name}`} ownerID={ownerID} person={person} onAnswered={refresh} />
        ))}
      </ul>
      {data.mail === "console_only" && <p className="text-muted-foreground">{t("owners.role.consoleOnly")}</p>}
      {error && <p className="text-risk-critical">{error}</p>}
      {canAsk && unanswered && (
        <div>
          <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void askAll()}>
            {t("owners.role.askAll")}
          </Button>
        </div>
      )}
    </section>
  );
}

function standing(person: Person, t: ReturnType<typeof useTranslation>["t"], formatDate: ReturnType<typeof useTranslation>["formatDate"]): string {
  switch (person.state) {
    case "accepted":
      return t("owners.role.accepted", { date: formatDate(person.answered_at ?? "") });
    case "not_answered":
      return t("owners.role.notAnswered", { date: formatDate(person.since ?? "") });
    case "declined":
      return t("owners.role.declined", { date: formatDate(person.answered_at ?? ""), reason: person.reason ?? "" });
    case "offboarded":
      return t("owners.role.offboarded");
    case "nobody_to_ask":
      return t(`owners.role.problem.${person.problem}` as MessageKey, { rights: (person.missing_rights ?? []).join(", ") });
    default:
      return t("owners.role.notAsked");
  }
}

function PersonRow({ ownerID, person, onAnswered }: { ownerID: string; person: Person; onAnswered: () => Promise<void> }) {
  const { t, formatDate } = useTranslation();
  const { toast } = useToast();
  const { user } = useAuth();
  const [declining, setDeclining] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const canAnswer = person.mine === true && !!user && hasPermission(user, "notifications:write");
  async function answer(answer: "accepted" | "declined") {
    setBusy(true);
    setError(null);
    try {
      await api.answerOwnerRole(ownerID, { role: person.role, answer, reason: answer === "declined" ? reason.trim() : undefined }, newIdempotencyKey());
      toast({ kind: "success", title: t("owners.role.answered") });
      setDeclining(false);
      await onAnswered();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }
  const repair = person.repair ? t(`owners.role.repair.${person.repair}` as MessageKey) : null;
  return (
    <li className="grid gap-1">
      <p>
        <span className="font-medium">{person.display_name || person.name}</span>
        <span className="text-muted-foreground"> · {person.role === "owner" ? t("owners.role.owner") : t("owners.role.backup")}</span>
      </p>
      <p className={person.state === "nobody_to_ask" || person.state === "declined" || person.state === "offboarded" ? "text-risk-critical" : undefined}>
        {standing(person, t, formatDate)}
      </p>
      {repair && <p className="text-muted-foreground">{repair}</p>}
      {canAnswer && person.state !== "accepted" && !declining && (
        <div className="flex flex-wrap gap-2">
          <Button type="button" size="sm" disabled={busy} onClick={() => void answer("accepted")}>
            {t("owners.role.accept")}
          </Button>
          <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => setDeclining(true)}>
            {t("owners.role.decline")}
          </Button>
        </div>
      )}
      {declining && (
        <div className="grid gap-2">
          <label className="grid gap-1 font-medium">
            {t("owners.role.declineReason")}
            <Textarea className="min-h-16 font-normal" value={reason} onChange={(event) => setReason(event.target.value)} maxLength={2000} />
          </label>
          <p className="text-muted-foreground">{t("owners.role.declineNote", { name: person.display_name || person.name })}</p>
          <div className="flex gap-2">
            <Button type="button" size="sm" disabled={busy || !reason.trim()} onClick={() => void answer("declined")}>
              {t("owners.role.declineConfirm")}
            </Button>
            <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={() => setDeclining(false)}>
              {t("source.cancel.19766ed6cc")}
            </Button>
          </div>
        </div>
      )}
      {error && <p className="text-risk-critical">{error}</p>}
    </li>
  );
}
