import { useEffect, useRef, type RefObject } from "react";

/** Moves the keyboard to an element when what it shows changes, so that the next control is one
 * Tab away instead of at the start of the page. The first render keeps the focus where it is. */
export function useFocusOnChange<T extends HTMLElement>(value: unknown): RefObject<T | null> {
  const target = useRef<T>(null);
  const previous = useRef(value);
  useEffect(() => {
    if (Object.is(previous.current, value)) return;
    previous.current = value;
    if (value !== null && value !== undefined && value !== false && value !== "") target.current?.focus();
  }, [value]);
  return target;
}
