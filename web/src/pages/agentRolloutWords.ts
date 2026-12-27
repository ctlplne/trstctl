import type { useTranslation } from "@/i18n/I18nProvider";
import { days, rings } from "./agentRolloutReview";

const statuses = ["pending", "running", "halted", "paused", "complete", "cancelled"] as const;
const machineStates = ["failed", "silent", "held", "off", "newer", "upgrading", "queued", "upgraded"] as const;

// rolloutWords turns the codes of a rollout into words. A code that this
// console does not know yet is shown as it came.
export function rolloutWords(t: ReturnType<typeof useTranslation>["t"]) {
  const word = <Code extends string>(known: readonly Code[], code: string | undefined, say: (code: Code) => string) =>
    known.includes(code as Code) ? say(code as Code) : code || "—";
  return {
    status: (code?: string) => word(statuses, code, (c) => t(`agents.rollout.status.${c}`)),
    ring: (code?: string | null) => word(rings, code ?? undefined, (c) => t(`agents.rollout.ringName.${c}`)),
    day: (code?: string) => word(days, code, (c) => t(`agents.rollout.day.${c}`)),
    state: (code?: string) => word(machineStates, code, (c) => t(`agents.rollout.state.${c}`)),
  };
}
