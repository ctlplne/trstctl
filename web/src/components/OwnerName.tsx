import { api } from "@/lib/api";
import { useApiQuery } from "@/lib/query";

/** An owner by name, with the ID beside it. The ID stands alone while the name is not at hand,
 * for example for somebody who may not read owners. */
export function OwnerName({ id }: { id: string }) {
  const owner = useApiQuery(["owner", id], () => api.owner(id), { retry: false });
  return (
    <>
      {owner.data?.name ? <span>{owner.data.name} · </span> : null}
      <span className="font-mono">{id}</span>
    </>
  );
}
