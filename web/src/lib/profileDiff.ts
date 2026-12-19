// SPDX-License-Identifier: BUSL-1.1

export interface DiffRow {
  kind: "Added" | "Removed" | "Changed";
  path: string;
  before: string;
  after: string;
}

export function diffProfileSpecs(before: unknown, after: unknown): DiffRow[] {
  const left = flattenSpec(before);
  const right = flattenSpec(after);
  const paths = Array.from(new Set([...left.keys(), ...right.keys()])).sort();
  const rows: DiffRow[] = [];
  for (const pathName of paths) {
    const beforeValue = left.get(pathName);
    const afterValue = right.get(pathName);
    if (beforeValue === afterValue) continue;
    if (beforeValue == null) {
      rows.push({ kind: "Added", path: pathName, before: "-", after: afterValue ?? "-" });
      continue;
    }
    if (afterValue == null) {
      rows.push({ kind: "Removed", path: pathName, before: beforeValue, after: "-" });
      continue;
    }
    rows.push({ kind: "Changed", path: pathName, before: beforeValue, after: afterValue });
  }
  return rows;
}

function flattenSpec(value: unknown, prefix = "", out = new Map<string, string>()): Map<string, string> {
  if (isPlainObject(value)) {
    const entries = Object.entries(value);
    if (entries.length === 0 && prefix) out.set(prefix, "{}");
    for (const [key, child] of entries) {
      flattenSpec(child, prefix ? `${prefix}.${key}` : key, out);
    }
    return out;
  }
  out.set(prefix || "(root)", formatFlatValue(value));
  return out;
}

function formatFlatValue(value: unknown): string {
  if (typeof value === "string") return value;
  return JSON.stringify(value);
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
