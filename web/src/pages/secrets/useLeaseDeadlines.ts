import { useEffect, useState } from "react";

type LeaseDeadline = { state: string; expires_at: string };

// Refresh both the history labels and the renewal controls at each deadline.
// An unchanged list can span several expirations between provider reads.
export function useLeaseDeadlines(rows: readonly LeaseDeadline[] | undefined) {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    if (!rows?.length) return;
    const deadlines = rows.filter((row) => row.state === "active").map((row) => Date.parse(row.expires_at));
    let timer: ReturnType<typeof setTimeout> | undefined;
    function checkDeadlines() {
      const current = Date.now();
      setNow(current);
      let next = Infinity;
      for (const deadline of deadlines) {
        if (deadline > current && deadline < next) next = deadline;
      }
      if (Number.isFinite(next)) timer = setTimeout(checkDeadlines, Math.min(2147483647, next - current));
    }
    checkDeadlines();
    return () => clearTimeout(timer);
  }, [rows]);
  return now;
}
