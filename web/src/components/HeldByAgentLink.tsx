import { Link, useInRouterContext } from "react-router-dom";
import { useTranslation } from "@/i18n/I18nProvider";

const endJobCommand = /agents end-job (\S+) \d+/;

/** The agent that a refusal names as the holder of the work in the way, or null when the text names none. */
export function heldByAgent(message: string): string | null {
  return endJobCommand.exec(message)?.[1] ?? null;
}

/** A link to the agent's page, shown after a refusal that says an agent holds the work in the way,
 * where the held jobs and the way to end one are. */
export function HeldByAgentLink({ message }: { message: unknown }) {
  const { t } = useTranslation();
  const inRouter = useInRouterContext();
  const agent = typeof message === "string" ? heldByAgent(message) : null;
  if (!agent) return null;
  const to = `/agents?agent=${encodeURIComponent(agent)}`;
  return (
    <p className="mt-1">
      {inRouter ? (
        <Link to={to} className="font-medium text-brand-accent underline">
          {t("agents.held.link")}
        </Link>
      ) : (
        <a href={to} className="font-medium text-brand-accent underline">
          {t("agents.held.link")}
        </a>
      )}
    </p>
  );
}
