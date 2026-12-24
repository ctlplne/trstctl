import { Link } from "react-router-dom";

/** A labeled count tile: the Certificates page's revocation-health summary and
 * the rogue-certificate panel's metrics. A note says what part of the count needs no action.
 * A tile that has a list links to exactly the things that it counts. */
export function HealthStat({ label, note, to, value }: { label: string; note?: string; to?: string; value: number }) {
  const body = (
    <>
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="text-xl font-semibold">{value}</div>
      {note ? <div className="text-xs text-muted-foreground">{note}</div> : null}
    </>
  );
  const box = "rounded-md border border-border px-3 py-2";
  return to ? (
    <Link to={to} className={`${box} block hover:bg-muted/40`}>
      {body}
    </Link>
  ) : (
    <div className={box}>{body}</div>
  );
}
