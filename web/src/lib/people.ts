// With single sign-in a person's ID says nothing to a reader. An answer carries the name and
// address beside it, for a reader who may read people. Show both, the name first.

export function who(id: string, person?: string): string;
export function who(id: string | undefined, person?: string): string | undefined;
export function who(id: string | null | undefined, person?: string): string | null | undefined;
export function who(id: string | null | undefined, person?: string): string | null | undefined {
  return id && person ? `${person} · ${id}` : id;
}

/** whoAll lists several people; people holds their names in the order of ids, "" where unknown. */
export function whoAll(ids: readonly string[], people?: readonly string[]): string {
  return ids.map((id, i) => who(id, people?.[i])).join(", ");
}
