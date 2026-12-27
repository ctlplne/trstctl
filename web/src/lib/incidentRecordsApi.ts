import { req } from "./apiTransport";
import type { IncidentDeclareRequest, IncidentRecord, IncidentRecordCloseRequest, IncidentRecordList } from "./api-types.gen";

const records = "/api/v1/incidents/records";

function post(path: string, body: IncidentDeclareRequest | IncidentRecordCloseRequest, key: string) {
  return req<IncidentRecord>(path, { method: "POST", headers: { "Idempotency-Key": key, "Content-Type": "application/json" }, body: JSON.stringify(body) });
}

export const incidentRecordsApi = {
  list: (state: "open" | "closed" | "" = "") => req<IncidentRecordList>(state ? `${records}?state=${state}` : records),
  open: (body: IncidentDeclareRequest, key: string) => post(records, body, key),
  close: (id: string, body: IncidentRecordCloseRequest, key: string) => post(`${records}/${encodeURIComponent(id)}/close`, body, key),
};
