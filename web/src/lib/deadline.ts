/** The time of a deadline that the server sent, or null when it sent none. A date of
 * year 1 is the server's empty time: not recorded, never a date that has passed. */
export function deadlineTime(value: string | null | undefined): number | null {
  const date = value ? new Date(value) : null;
  return date && Number.isFinite(date.getTime()) && date.getUTCFullYear() > 1 ? date.getTime() : null;
}
