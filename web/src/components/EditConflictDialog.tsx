import { useEffect, useRef, useState } from "react";
import { Dialog } from "@/components/Dialog";
import { Button } from "@/components/ui/button";
import { useTranslation } from "@/i18n/I18nProvider";
import { setEditConflictReviewer, type EditConflict, type EditRecord } from "@/lib/editConflict";

type Waiting = { conflict: EditConflict; answer: (chosen: EditRecord | null) => void };

type Row = { field: string; bothChanged: boolean; takeTheirs: boolean };

const shown = (value: unknown): string =>
  value === undefined || value === null || value === ""
    ? "—"
    : Array.isArray(value)
      ? value.map(shown).join(", ") || "—"
      : typeof value === "object"
        ? JSON.stringify(value)
        : String(value);

const same = (a: unknown, b: unknown) => shown(a) === shown(b);

const fieldName = (field: string) => field.charAt(0).toUpperCase() + field.slice(1).replace(/_/g, " ");

/** The fields in which the refused save differs from the record as it is now. A field that only
 * the other person changed starts on their value, everything else on the typed one. A value that
 * the server does not give back, such as a secret, is never shown. */
export function conflictRows({ yours, base, current }: EditConflict): Row[] {
  if (!current) return [];
  return Object.keys(yours)
    .filter((field) => field !== "revision" && field in current && !same(yours[field], current[field]))
    .map((field) => {
      const known = base !== undefined && field in base;
      const youKept = known && same(yours[field], base[field]);
      const theyKept = known && same(current[field], base[field]);
      return { field, takeTheirs: youKept, bothChanged: known && !youKept && !theyKept };
    });
}

export function EditConflictDialog() {
  const { t } = useTranslation();
  const [waiting, setWaiting] = useState<Waiting | null>(null);
  const [rows, setRows] = useState<Row[]>([]);
  const heading = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    setEditConflictReviewer(
      (conflict) =>
        new Promise((answer) => {
          setRows(conflictRows(conflict));
          setWaiting({ conflict, answer });
        }),
    );
    return () => setEditConflictReviewer(undefined);
  }, []);

  if (!waiting) return null;
  const { conflict, answer } = waiting;
  const finish = (chosen: EditRecord | null) => {
    setWaiting(null);
    answer(chosen);
  };
  const save = () => {
    const chosen = { ...conflict.yours };
    if ("revision" in chosen && conflict.current) chosen.revision = conflict.current.revision;
    for (const row of rows) if (row.takeTheirs) chosen[row.field] = conflict.current?.[row.field];
    finish(chosen);
  };
  const choose = (field: string, takeTheirs: boolean) => setRows((all) => all.map((row) => (row.field === field ? { ...row, takeTheirs } : row)));

  return (
    <Dialog open onClose={() => finish(null)} titleId="edit-conflict-title" descriptionId="edit-conflict-detail" initialFocusRef={heading} role="alertdialog">
      <h2 ref={heading} tabIndex={-1} id="edit-conflict-title" className="text-title font-semibold">
        {t("conflict.title")}
      </h2>
      <p id="edit-conflict-detail">{conflict.detail}</p>
      {conflict.current && rows.length > 0 ? (
        <div className="grid gap-3">
          {rows.map((row) => (
            <fieldset key={row.field} className="grid gap-2 rounded-control border border-border p-3 sm:grid-cols-2">
              <legend className="px-1 text-sm font-semibold">{fieldName(row.field)}</legend>
              {row.bothChanged ? <p className="text-caption text-status-warning sm:col-span-2">{t("conflict.bothChanged")}</p> : null}
              <label className="flex min-w-0 items-start gap-2 text-sm">
                <input type="radio" name={`conflict-${row.field}`} checked={!row.takeTheirs} onChange={() => choose(row.field, false)} className="mt-1" />
                <span className="min-w-0 wrap-anywhere">
                  <span className="block font-medium">{t("conflict.yours")}</span>
                  {shown(conflict.yours[row.field])}
                </span>
              </label>
              <label className="flex min-w-0 items-start gap-2 text-sm">
                <input type="radio" name={`conflict-${row.field}`} checked={row.takeTheirs} onChange={() => choose(row.field, true)} className="mt-1" />
                <span className="min-w-0 wrap-anywhere">
                  <span className="block font-medium">{t("conflict.theirs")}</span>
                  {shown(conflict.current?.[row.field])}
                </span>
              </label>
            </fieldset>
          ))}
        </div>
      ) : conflict.current ? (
        <p className="text-sm text-muted-foreground">{t("conflict.nothingToChoose")}</p>
      ) : null}
      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" variant="outline" onClick={() => finish(null)}>
          {t("conflict.back")}
        </Button>
        {conflict.current ? (
          <Button type="button" onClick={save}>
            {t("conflict.save")}
          </Button>
        ) : null}
      </div>
    </Dialog>
  );
}
