// SPDX-License-Identifier: BUSL-1.1
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { formatDateTime, type FormatPolicy } from "@/i18n/format";
import { useTranslation } from "@/i18n/I18nProvider";
import type { SignInChecks, SignInCheckTest } from "@/lib/api-types.gen";
import { apiProblemMessage } from "@/lib/apiProblem";
import { mutate, newIdempotencyKey, req } from "@/lib/apiTransport";
import { useApiQuery } from "@/lib/query";

const endpoint = "/api/v1/access/sign-in-checks";

const answerLabels: Record<string, string> = {
  yes: "signin.leave.answer.yes",
  refused: "signin.leave.answer.refused",
  expired: "signin.leave.answer.expired",
  silent: "signin.leave.answer.silent",
  not_possible: "signin.leave.answer.notPossible",
};

/** What happens here when somebody leaves the organization, and after how long. */
export function SignInChecksPanel({ canManage, formatPolicy }: { canManage: boolean; formatPolicy: FormatPolicy }) {
  const { t } = useTranslation();
  const [scope] = useState(() => newIdempotencyKey());
  const query = useApiQuery(["sign-in-checks", scope], ({ signal }) => req<SignInChecks>(endpoint, { signal, cache: "no-store" }), { retry: false });
  const data = query.data;
  return (
    <section aria-labelledby="sign-in-leave-heading" className="grid gap-3 rounded-control border border-border p-3 text-sm">
      <h3 id="sign-in-leave-heading" className="text-body font-semibold">
        {t("signin.leave.heading")}
      </h3>
      {data ? (
        <Loaded key={`${data.interval_minutes}/${data.silence_minutes}`} data={data} canManage={canManage} formatPolicy={formatPolicy} reread={query.refetch} />
      ) : query.loading ? (
        <p role="status">{t("signin.leave.loading")}</p>
      ) : (
        <div role="alert" className="grid justify-items-start gap-2">
          <p>{query.error ?? t("signin.leave.failed")}</p>
          <Button type="button" size="sm" variant="outline" onClick={query.refetch}>
            {t("signin.own.retry")}
          </Button>
        </div>
      )}
    </section>
  );
}

function Loaded({ data, canManage, formatPolicy, reread }: { data: SignInChecks; canManage: boolean; formatPolicy: FormatPolicy; reread: () => void }) {
  const { t } = useTranslation();
  const [interval, setIntervalMinutes] = useState(String(data.interval_minutes));
  const [silence, setSilence] = useState(String(data.silence_minutes));
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const answer = (value: string) => t((answerLabels[value] ?? "signin.leave.answer.silent") as "signin.leave.answer.silent");

  async function run(work: () => Promise<string>) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      setNotice(await work());
      reread();
    } catch (failure) {
      setError(apiProblemMessage(failure, t("signin.leave.failed")));
    } finally {
      setBusy(false);
    }
  }

  function save(event: FormEvent) {
    event.preventDefault();
    void run(async () => {
      await mutate("PUT", endpoint, { interval_minutes: Number(interval), silence_minutes: Number(silence) }, newIdempotencyKey());
      return t("signin.leave.saved");
    });
  }

  const askedAgain =
    data.asked_again === "works"
      ? t("signin.leave.asked.works", { minutes: String(data.interval_minutes) })
      : data.asked_again === "not_possible"
        ? t("signin.leave.asked.notPossible")
        : t("signin.leave.asked.unknown");

  return (
    <div className="grid gap-3">
      <dl className="grid gap-2">
        <div>
          <dt className="font-medium">{t("signin.leave.askedTitle")}</dt>
          <dd className="text-muted-foreground">
            {askedAgain}
            {data.detail ? <span className="block">{data.detail}</span> : null}
            {data.last_asked_at && data.last_answer ? (
              <span className="block">
                {t("signin.leave.last", { when: formatDateTime(data.last_asked_at, formatPolicy), answer: answer(data.last_answer) })}
              </span>
            ) : null}
            {data.waiting_sessions > 0 ? (
              <span className="block text-status-warning">{t("signin.leave.waiting", { count: String(data.waiting_sessions) })}</span>
            ) : null}
          </dd>
        </div>
        <div>
          <dt className="font-medium">{t("signin.leave.backchannelTitle")}</dt>
          <dd className="wrap-anywhere text-muted-foreground">
            {t(data.backchannel_announced ? "signin.leave.backchannelAnnounced" : "signin.leave.backchannelUnknown", {
              address: window.location.origin + data.backchannel_path,
            })}
          </dd>
        </div>
        <div>
          <dt className="font-medium">{t("signin.leave.scimTitle")}</dt>
          <dd className="text-muted-foreground">{t(data.scim_members ? "signin.leave.scimUsed" : "signin.leave.scimUnused")}</dd>
        </div>
      </dl>
      {canManage ? (
        <>
          <form className="flex flex-wrap items-end gap-3" onSubmit={save}>
            <label className="grid gap-1">
              {t("signin.leave.interval")}
              <Input type="number" min={1} max={720} value={interval} onChange={(event) => setIntervalMinutes(event.target.value)} />
            </label>
            <label className="grid gap-1">
              {t("signin.leave.silence")}
              <Input type="number" min={0} max={720} value={silence} onChange={(event) => setSilence(event.target.value)} />
            </label>
            <Button type="submit" size="sm" variant="outline" disabled={busy}>
              {t("signin.leave.save")}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  const result = await mutate<SignInCheckTest>("POST", `${endpoint}/test`, undefined, newIdempotencyKey());
                  return [t("signin.leave.tested", { answer: answer(result.answer) }), result.detail].filter(Boolean).join(" ");
                })
              }
            >
              {t("signin.leave.test")}
            </Button>
          </form>
          <p className="text-caption text-muted-foreground">{t("signin.leave.testHelp")}</p>
        </>
      ) : null}
      {notice ? <p role="status">{notice}</p> : null}
      {error ? (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      ) : null}
    </div>
  );
}
