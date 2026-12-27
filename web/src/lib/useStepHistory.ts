import { useEffect, useRef } from "react";

// The browser's Back button goes one step back inside a wizard. Each step forward adds a history
// entry for the same address; going back, by either button, takes it away again.
export function useStepHistory(index: number, onPrevious?: () => void): void {
  const previous = useRef(index);
  const added = useRef(0);
  const skip = useRef(0);
  const back = useRef(onPrevious);
  useEffect(() => {
    back.current = onPrevious;
  });

  useEffect(() => {
    const moved = index - previous.current;
    previous.current = index;
    if (moved > 0) {
      const state = (window.history.state ?? {}) as { idx?: number };
      window.history.pushState({ ...state, idx: (state.idx ?? 0) + 1 }, "");
      added.current += 1;
    } else if (moved < 0 && added.current > 0) {
      const entries = Math.min(added.current, -moved);
      added.current -= entries;
      skip.current += 1;
      window.history.go(-entries);
    }
  }, [index]);

  useEffect(() => {
    function onPop() {
      if (skip.current > 0) {
        skip.current -= 1;
        return;
      }
      if (added.current === 0 || !back.current) return;
      added.current -= 1;
      previous.current -= 1;
      back.current();
    }
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);
}
