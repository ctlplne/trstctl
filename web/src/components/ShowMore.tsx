import { useCallback, useEffect, useId, useState } from "react";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";

const defaultStep = 20;

export interface ShowMoreState<T> {
  visible: T[];
  total: number;
  shown: number;
  initial: number;
  step: number;
  showNext: () => void;
  showAll: () => void;
  showFewer: () => void;
  /** Spread on each rendered entry so focus can move to the first new one. */
  itemProps: (index: number) => { "data-show-more": string; "data-show-more-index": number; tabIndex?: number };
}

/**
 * useShowMore cuts a list to its first `initial` entries and lets the person
 * reveal the next `step`, then all. The state is only a count, so a refresh
 * that replaces the entries keeps what the person already opened.
 */
export function useShowMore<T>(items: readonly T[], initial = 5, step = defaultStep): ShowMoreState<T> {
  const scope = useId();
  const [limit, setLimit] = useState(initial);
  const [focusIndex, setFocusIndex] = useState<number | null>(null);
  const total = items.length;
  const shown = Math.min(limit, total);

  useEffect(() => {
    if (focusIndex === null) return;
    document.querySelector<HTMLElement>(`[data-show-more="${CSS.escape(scope)}"][data-show-more-index="${focusIndex}"]`)?.focus();
    setFocusIndex(null);
  }, [focusIndex, scope]);

  const showNext = useCallback(() => {
    setFocusIndex(shown);
    setLimit(shown + step);
  }, [shown, step]);
  const showAll = useCallback(() => {
    setFocusIndex(shown);
    setLimit(Number.MAX_SAFE_INTEGER);
  }, [shown]);
  const showFewer = useCallback(() => setLimit(initial), [initial]);

  return {
    visible: items.slice(0, shown),
    total,
    shown,
    initial,
    step,
    showNext,
    showAll,
    showFewer,
    itemProps: (index) => ({ "data-show-more": scope, "data-show-more-index": index, tabIndex: index === focusIndex ? -1 : undefined }),
  };
}

/**
 * ShowMore states how much of a list is on screen and offers the rest. It
 * renders nothing while the whole list fits. Pass `capped` when the server
 * itself cut the list, so the count is never presented as the whole.
 */
export function ShowMore<T>({
  state,
  capped = false,
  serverTotal,
  className,
}: {
  state: ShowMoreState<T>;
  capped?: boolean;
  /** How many the server counts when it sent fewer than that. */
  serverTotal?: number;
  className?: string;
}) {
  const { t } = useTranslation();
  const cut = capped || (serverTotal !== undefined && serverTotal > state.total);
  if (state.total <= state.initial && !cut) return null;
  const remaining = state.total - state.shown;
  const nextCount = Math.min(state.step, remaining);
  return (
    <div className={className ?? "mt-3 flex flex-wrap items-center gap-3"} data-testid="show-more">
      <p role="status" aria-live="polite" className="text-caption text-muted-foreground">
        {remaining > 0
          ? t("showMore.status", { shown: state.shown, total: state.total })
          : cut && serverTotal !== undefined
            ? t("showMore.newestOf", { total: state.total, all: serverTotal })
            : t(cut ? "showMore.allLoaded" : "showMore.allShown", { total: state.total })}
      </p>
      {remaining > 0 && (
        <Button type="button" size="sm" variant="outline" onClick={state.showNext}>
          {t("showMore.next", { count: nextCount })}
        </Button>
      )}
      {remaining > state.step && (
        <Button type="button" size="sm" variant="ghost" onClick={state.showAll}>
          {t("showMore.all", { total: state.total })}
        </Button>
      )}
      {remaining === 0 && state.shown > state.initial && (
        <Button type="button" size="sm" variant="ghost" onClick={state.showFewer}>
          {t("showMore.fewer")}
        </Button>
      )}
    </div>
  );
}
