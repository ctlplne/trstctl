import { useCallback, useRef, useState } from "react";

// A replacement value or typed confirmation belongs to one secret. Choosing
// another row or changing the name must start a fresh decision.
export function useSecretChangeDraft() {
  const [name, selectName] = useState("");
  const [entry, setEntry] = useState("");
  const [error, setError] = useState<string | null>(null);
  const field = useRef<HTMLInputElement>(null);

  const setName = useCallback((next: string) => {
    selectName(next);
    setEntry("");
    setError(null);
  }, []);

  const prepare = useCallback(
    (next: string) => {
      setName(next);
      const input = field.current;
      const section = input?.closest("details");
      if (section) section.open = true;
      input?.focus();
    },
    [setName],
  );

  return { name, setName, entry, setEntry, error, setError, field, prepare };
}
