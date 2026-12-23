import { useEffect } from "react";

/** A link may carry the search of a list (?q=), and may be followed while that list is open. */
export function useLinkedSearch(params: URLSearchParams, apply: (text: string) => void) {
  const linked = params.get("q");
  useEffect(() => {
    if (linked !== null) apply(linked);
  }, [linked, apply]);
}
