/** A labeled count tile: the Certificates page's revocation-health summary and
 * the rogue-certificate panel's metrics. A note says what part of the count needs no action. */
export function HealthStat({ label, note, value }: { label: string; note?: string; value: number }) {
  return (
    <div className="rounded-md border border-border px-3 py-2">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="text-xl font-semibold">{value}</div>
      {note ? <div className="text-xs text-muted-foreground">{note}</div> : null}
    </div>
  );
}
