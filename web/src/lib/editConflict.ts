// A save that was made from an older copy of a record is refused by the server (409
// record_changed). The transport asks the registered reviewer what to send instead, so every
// edit form keeps what was typed without code of its own.

export type EditRecord = Record<string, unknown>;

export interface EditConflict {
  /** What the person tried to save. */
  yours: EditRecord;
  /** The record the form started from, when the console still has it. */
  base?: EditRecord;
  /** The record as it is now; null when it was removed. */
  current: EditRecord | null;
  detail: string;
}

/** Answers what to save instead, or null to go back to the form without saving. */
export type EditConflictReviewer = (conflict: EditConflict) => Promise<EditRecord | null>;

let reviewer: EditConflictReviewer | undefined;

export function setEditConflictReviewer(next: EditConflictReviewer | undefined): void {
  reviewer = next;
}

export function editConflictReviewer(): EditConflictReviewer | undefined {
  return reviewer;
}

const remembered = new Map<string, EditRecord>();
const rememberedLimit = 2000;

/** Keeps the records that were read, by revision, to tell later which side changed a field. */
export function rememberRevisions(value: unknown): void {
  if (Array.isArray(value)) {
    value.forEach(rememberRevisions);
    return;
  }
  if (!value || typeof value !== "object") return;
  const record = value as EditRecord;
  if (typeof record.edit_revision === "string") {
    remembered.delete(record.edit_revision);
    remembered.set(record.edit_revision, record);
    if (remembered.size > rememberedLimit) remembered.delete(remembered.keys().next().value as string);
  }
  Object.values(record).forEach(rememberRevisions);
}

export function rememberedRecord(revision: string): EditRecord | undefined {
  return remembered.get(revision);
}

export function readConflict(body: string): { current: EditRecord | null; detail: string } | null {
  try {
    const problem = JSON.parse(body) as { code?: unknown; current?: unknown; detail?: unknown };
    if (problem.code !== "record_changed") return null;
    return { current: (problem.current as EditRecord | null) ?? null, detail: typeof problem.detail === "string" ? problem.detail : "" };
  } catch {
    return null;
  }
}
