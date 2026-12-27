import { req } from "./apiTransport";
import type { HostFileChange, HostFileChangeList } from "./api-types.gen";

const changes = "/api/v1/hosts/file-changes";

export type HostFileFilter = { certificate_id?: string; target_id?: string };

function post(id: string, action: "put-back" | "release", key: string) {
  return req<HostFileChange>(`${changes}/${encodeURIComponent(id)}/${action}`, { method: "POST", headers: { "Idempotency-Key": key } });
}

export const hostFilesApi = {
  list: (filter: HostFileFilter = {}) => {
    const query = new URLSearchParams(filter as Record<string, string>).toString();
    return req<HostFileChangeList>(query ? `${changes}?${query}` : changes);
  },
  putBack: (id: string, key: string) => post(id, "put-back", key),
  release: (id: string, key: string) => post(id, "release", key),
};
