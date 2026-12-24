import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { Bell, CheckCircle2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useCan } from "@/components/rbac";
import { useTranslation } from "@/i18n/I18nProvider";
import { api, type NotificationChannelRequest } from "@/lib/api";
import { apiProblemMessage } from "@/lib/apiProblem";
import { useApiQuery, useQueryClient } from "@/lib/query";
import { warningChannelReady } from "@/lib/warningsReminder";

type Choice = "slack" | "webhook" | "email";

/** The first-run question where warnings should go. Slack and a webhook are set up here with the
 * same request the alert pages send; e-mail belongs to the server's own settings, so the step says
 * where to look. "Later" is an answer too, and Home asks once more. */
export function WarningsStep({ deferred, onDefer }: { deferred: boolean; onDefer: (deferred: boolean) => void }) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const canWrite = useCan("notifications:write");
  const channels = useApiQuery(["alert-center", "channels"], () => api.notificationChannels(), { retry: false });
  const ready = warningChannelReady(channels.data?.items);
  const [choice, setChoice] = useState<Choice>("slack");
  const [url, setUrl] = useState("");
  const [label, setLabel] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState<string | null>(null);

  async function save(event: FormEvent) {
    event.preventDefault();
    if (choice === "email") return;
    setBusy(true);
    setError(null);
    try {
      const request: NotificationChannelRequest = {
        id: choice,
        channel_type: choice,
        label: label.trim() || undefined,
        endpoint_url: url.trim(),
        enabled: true,
      };
      const channel = await api.createNotificationChannel(request);
      setSaved(channel.label);
      setUrl("");
      onDefer(false);
      void queryClient.invalidateQueries({ queryKey: ["alert-center", "channels"] });
    } catch (err) {
      setError(apiProblemMessage(err, t("wizard.warnings.saveFailed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="step-warnings-heading" className="grid gap-4">
      <div className="flex items-start gap-3">
        <Bell className="mt-1 h-5 w-5 shrink-0 text-brand-accent" aria-hidden="true" />
        <div>
          <h3 id="step-warnings-heading" className="text-title font-semibold">
            {t("wizard.warnings.heading")}
          </h3>
          <p className="mt-1 text-sm text-muted-foreground">{t("wizard.warnings.description")}</p>
        </div>
      </div>
      {ready || saved ? (
        <p role="status" className="flex items-center gap-2 text-sm font-medium text-status-success">
          <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
          {saved ? t("wizard.warnings.saved", { name: saved }) : t("wizard.warnings.exists")}
        </p>
      ) : (
        <>
          <fieldset className="grid gap-2" disabled={busy}>
            <legend className="sr-only">{t("wizard.warnings.heading")}</legend>
            {(["slack", "webhook", "email"] as const).map((option) => (
              <label key={option} className="flex items-center gap-2 text-sm font-medium">
                <input type="radio" name="warnings-channel" checked={choice === option} onChange={() => setChoice(option)} />
                {t(`wizard.warnings.choice.${option}`)}
              </label>
            ))}
          </fieldset>
          {choice === "email" ? (
            <p className="text-sm text-muted-foreground">
              {t("wizard.warnings.email")}{" "}
              <Link to="/notifications" className="font-medium text-brand-accent underline">
                {t("wizard.warnings.openAlerts")}
              </Link>
            </p>
          ) : canWrite ? (
            <form className="grid gap-3 sm:max-w-xl" onSubmit={(event) => void save(event)}>
              <label className="grid gap-1 text-sm font-medium">
                {t(choice === "slack" ? "wizard.warnings.slackUrl" : "wizard.warnings.webhookUrl")}
                <input
                  required
                  type={choice === "slack" ? "password" : "url"}
                  value={url}
                  onChange={(event) => setUrl(event.target.value)}
                  autoComplete="off"
                  spellCheck={false}
                  className="rounded-control border border-border bg-background px-3 py-2 text-sm font-normal"
                />
              </label>
              <label className="grid gap-1 text-sm font-medium">
                {t("wizard.warnings.name")}
                <input
                  value={label}
                  onChange={(event) => setLabel(event.target.value)}
                  className="rounded-control border border-border bg-background px-3 py-2 text-sm font-normal"
                />
              </label>
              <Button type="submit" className="justify-self-start" loading={busy}>
                {t("wizard.warnings.save")}
              </Button>
            </form>
          ) : (
            <p className="text-sm text-muted-foreground">{t("wizard.warnings.noRight")}</p>
          )}
          {error && (
            <p role="alert" className="text-sm text-destructive">
              {error}
            </p>
          )}
          {deferred ? (
            <div className="grid justify-items-start gap-2 border-s-2 border-border ps-3 text-sm text-muted-foreground">
              <p>{t("wizard.warnings.later")}</p>
              <Button type="button" variant="ghost" onClick={() => onDefer(false)}>
                {t("wizard.warnings.resume")}
              </Button>
            </div>
          ) : (
            <Button type="button" variant="ghost" className="justify-self-start" onClick={() => onDefer(true)}>
              {t("wizard.warnings.skip")}
            </Button>
          )}
        </>
      )}
    </section>
  );
}
