import type { ReactNode } from "react";
import { useTranslation } from "@/i18n/I18nProvider";
import type { Problem, Words } from "@/lib/orderedRolloutView";
import { cn } from "@/lib/utils";

export function Problems({ problems }: { problems: Problem[] }) {
  const { t } = useTranslation();
  if (problems.length === 0) return null;
  return (
    <ul className="grid gap-2">
      {problems.map((problem, index) => (
        <li
          key={`${problem.key}-${index}`}
          className={cn(
            "rounded-control border p-3 text-sm wrap-anywhere",
            problem.level === "block" ? "border-destructive/50 bg-destructive/10" : "border-warning-border bg-warning-subtle text-warning-foreground",
          )}
        >
          <strong>{t(problem.level === "block" ? "rollout.problem.mustFix" : "rollout.problem.note")}</strong> {t(problem.key, problem.values)}
        </li>
      ))}
    </ul>
  );
}

/** A command that a person runs on a host, with the host named above it. */
export function Command({ label, line }: { label: Words; line: string }) {
  const { t } = useTranslation();
  return (
    <figure className="grid gap-1">
      <figcaption className="text-caption text-muted-foreground">{t(label.key, label.values)}</figcaption>
      <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-control border border-border bg-muted/40 p-3 font-mono text-xs select-all">
        <code>{line}</code>
      </pre>
    </figure>
  );
}

export function Panel({ title, id, children }: { title: ReactNode; id: string; children: ReactNode }) {
  return (
    <section aria-labelledby={id} className="grid min-w-0 gap-3 rounded-panel border border-border bg-card p-4 shadow-elevation1 *:min-w-0">
      <h2 id={id} className="text-title font-semibold wrap-anywhere">
        {title}
      </h2>
      {children}
    </section>
  );
}
