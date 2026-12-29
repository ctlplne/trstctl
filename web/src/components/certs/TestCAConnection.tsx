import { Can } from "@/components/rbac";
import { CACheck } from "@/pages/cahierarchy/CACheckParts";

/** The connection test of the CA whose outage holds a certificate up. */
export function TestCAConnection({ authority }: { authority?: string }) {
  if (!authority) return null;
  return (
    <Can permission="issuers:write">
      <CACheck id={authority} name={authority} />
    </Can>
  );
}
