import { useCallback, useRef } from "react";
import { newIdempotencyKey } from "./apiTransport";

/** One Idempotency-Key per exact request. Asking again with the same request
 * after a lost answer sends the same key, so the server answers once; a changed
 * request, or a finished one, gets a new key. */
export function useRetryKey() {
  const current = useRef<{ request: string; key: string } | null>(null);
  const keyFor = useCallback((request: unknown) => {
    const serialized = JSON.stringify(request);
    if (current.current?.request !== serialized) current.current = { request: serialized, key: newIdempotencyKey() };
    return current.current.key;
  }, []);
  const finish = useCallback(() => {
    current.current = null;
  }, []);
  return { keyFor, finish };
}
