// The lengths of time that people type. The same forms as the server reads: days, weeks and years
// (a year is 365 days), or hours, minutes and seconds such as 36h or 1h30m.

const seconds: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86_400, w: 604_800, y: 31_536_000 };

export function durationSeconds(text: string): number | null {
  const trimmed = text.trim().toLowerCase();
  const calendar = /^(\d+)\s*(d|days?|w|weeks?|y|years?)$/.exec(trimmed);
  if (calendar) return Number(calendar[1]) * seconds[calendar[2][0]];
  if (!/^(\d+(h|m|s))+$/.test(trimmed)) return null;
  let total = 0;
  for (const part of trimmed.matchAll(/(\d+)(h|m|s)/g)) total += Number(part[1]) * seconds[part[2]];
  return total;
}

/** The form every release of the server reads: "90d" becomes "2160h". Other text stays as typed. */
export function goDuration(text: string): string {
  if (!/^\s*\d+\s*(d|days?|w|weeks?|y|years?)\s*$/i.test(text)) return text;
  return `${durationSeconds(text)! / 3600}h`;
}

/** The shortest exact way to write a number of seconds in a field. */
export function durationField(total: number): string {
  for (const unit of ["y", "d", "h", "m"]) {
    if (total > 0 && total % seconds[unit] === 0) return `${total / seconds[unit]}${unit}`;
  }
  return `${total}s`;
}
