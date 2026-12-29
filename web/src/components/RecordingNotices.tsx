import { useTranslation } from "@/i18n/I18nProvider";

/** Says before the first session which privileged sessions cannot be recorded. */
export function RecordingNotices({ notices }: { notices?: string[] }) {
  const { t } = useTranslation();
  if (!notices?.length) return null;
  return (
    <section role="status" aria-label={t("recordingNotice.heading")} className="ui-panel grid min-w-0 gap-1 p-comfortable text-sm">
      <h2 className="font-semibold">{t("recordingNotice.heading")}</h2>
      {notices.map((notice) => (
        <p key={notice} className="min-w-0 wrap-anywhere">
          {notice}
        </p>
      ))}
    </section>
  );
}
