import { LoadingState } from "@/components/StatePrimitives";
import { useTranslation } from "@/i18n/I18nProvider";

/** The frame of a page — top band, side rail, content area — drawn before anything has loaded, so that a
 * slow start shows where things will be instead of one word on a blank page. */
export function ShellFrame() {
  const { t } = useTranslation();
  return (
    <div className="grid min-h-screen grid-rows-[auto_1fr] bg-background text-foreground">
      <div aria-hidden="true" className="h-14 border-b border-border bg-card" />
      <div className="grid md:grid-cols-[16rem_1fr]">
        <div aria-hidden="true" className="hidden gap-3 border-r border-border bg-card p-4 md:grid md:content-start">
          {[0, 1, 2, 3, 4, 5].map((row) => (
            <div key={row} className="h-4 rounded-control bg-muted" style={{ width: `${70 - row * 6}%` }} />
          ))}
        </div>
        <main className="grid content-start gap-4 p-6" aria-busy="true">
          <div aria-hidden="true" className="h-7 w-1/3 rounded-control bg-muted" />
          <LoadingState>{t("app.loading")}</LoadingState>
        </main>
      </div>
    </div>
  );
}
