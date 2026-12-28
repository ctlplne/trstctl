import { mutate, req } from "./apiTransport";
import type {
  ADCSDecision,
  ADCSDecisionApproval,
  ADCSDecisionList,
  ADCSDecisionRequest,
  ADCSDecisionStart,
  CodeSigningKeyCSR,
  CodeSigningKeyCertificate,
  CodeSigningKeyIssueRequest,
  CodeSigningKeyCSRRequest,
  CodeSigningKeyCreateRequest,
  CodeSigningKeyExchangeRequest,
  CodeSigningKeyList,
  CodeSigningIdentityList,
  CodeSigningKeyStateRequest,
  CodeSigningKeyStatus,
  CodeSigningRekorBundle,
  IncidentCloseRequest,
  IncidentClosure,
  ITSMTicket,
  TicketCloseRequest,
  TicketList,
  KeyVaultDisable,
  KeyVaultDisableList,
  KeyVaultDisableRequest,
  MDMCheckIn,
  MDMCheckInApproval,
  MDMCheckInList,
  MDMCheckInRequest,
  MDMCheckInStart,
  SSHKRLAdoption,
  SSHKRLAdoptionList,
  SSHKRLAdoptionRecord,
  SSHKRLReset,
  SSHKRLResetRequest,
} from "./api-types.gen";

const enc = encodeURIComponent;

export const listADCSDecisions = (issuerID: string, signal?: AbortSignal) =>
  req<ADCSDecisionList>(`/api/v1/external-cas/${enc(issuerID)}/adcs-decisions`, { signal });

export const requestADCSDecisionApproval = (issuerID: string, requestID: number, body: ADCSDecisionRequest, idempotencyKey?: string) =>
  mutate<ADCSDecisionApproval>("POST", `/api/v1/external-cas/${enc(issuerID)}/adcs-requests/${requestID}/approval-requests`, body, idempotencyKey);

export const executeADCSDecision = (issuerID: string, requestID: number, body: ADCSDecisionStart, idempotencyKey?: string) =>
  mutate<ADCSDecision>("POST", `/api/v1/external-cas/${enc(issuerID)}/adcs-requests/${requestID}/decisions`, body, idempotencyKey);

export const listKeyVaultDisables = (certificateID: string, signal?: AbortSignal) =>
  req<KeyVaultDisableList>(`/api/v1/certificates/${enc(certificateID)}/key-vault-disables`, { signal });

export const disableKeyVaultCertificate = (certificateID: string, body: KeyVaultDisableRequest, idempotencyKey?: string) =>
  mutate<KeyVaultDisable>("POST", `/api/v1/certificates/${enc(certificateID)}/key-vault-disable`, body, idempotencyKey);

export const listTickets = ({ certificateId, incidentId }: { certificateId?: string; incidentId?: string }, signal?: AbortSignal) =>
  req<TicketList>(`/api/v1/itsm/tickets${certificateId ? `?certificate_id=${enc(certificateId)}` : incidentId ? `?incident_id=${enc(incidentId)}` : ""}`, {
    signal,
  });

export const closeTicket = (ticketID: string, body: TicketCloseRequest, idempotencyKey?: string) =>
  mutate<ITSMTicket>("POST", `/api/v1/itsm/tickets/${enc(ticketID)}/close`, body, idempotencyKey);

export const getIncidentClosure = (executionID: string, signal?: AbortSignal) =>
  req<IncidentClosure>(`/api/v1/incidents/executions/${enc(executionID)}/closure`, { signal });

export const closeIncidentExecution = (executionID: string, body: IncidentCloseRequest, idempotencyKey?: string) =>
  mutate<IncidentClosure>("POST", `/api/v1/incidents/executions/${enc(executionID)}/close`, body, idempotencyKey);

export const listMDMCheckIns = (mdm: string, signal?: AbortSignal) => req<MDMCheckInList>(`/api/v1/mdm/${enc(mdm)}/check-ins`, { signal });

export const requestMDMCheckInApproval = (mdm: string, deviceID: string, body: MDMCheckInRequest, idempotencyKey?: string) =>
  mutate<MDMCheckInApproval>("POST", `/api/v1/mdm/${enc(mdm)}/devices/${enc(deviceID)}/check-in/approval-requests`, body, idempotencyKey);

export const executeMDMCheckIn = (mdm: string, deviceID: string, body: MDMCheckInStart, idempotencyKey?: string) =>
  mutate<MDMCheckIn>("POST", `/api/v1/mdm/${enc(mdm)}/devices/${enc(deviceID)}/check-ins`, body, idempotencyKey);

export const getCodeSigningRekorBundle = (operationID: string, signal?: AbortSignal) =>
  req<CodeSigningRekorBundle>(`/api/v1/code-signing/identities/${enc(operationID)}/rekor-bundle`, { signal });

export const createCodeSigningKeyCSR = (keyID: string, body: CodeSigningKeyCSRRequest, idempotencyKey?: string) =>
  mutate<CodeSigningKeyCSR>("POST", `/api/v1/code-signing/keys/${enc(keyID)}/csr`, body, idempotencyKey);

export const issueCodeSigningKeyCertificate = (keyID: string, body: CodeSigningKeyIssueRequest, idempotencyKey?: string) =>
  mutate<CodeSigningKeyCertificate>("POST", `/api/v1/code-signing/keys/${enc(keyID)}/certificate-issuances`, body, idempotencyKey);

export const createCodeSigningKey = (body: CodeSigningKeyCreateRequest, idempotencyKey?: string) =>
  mutate<CodeSigningKeyStatus>("POST", "/api/v1/code-signing/keys", body, idempotencyKey);

export const exchangeCodeSigningKey = (keyID: string, body: CodeSigningKeyExchangeRequest, idempotencyKey?: string) =>
  mutate<CodeSigningKeyStatus>("POST", `/api/v1/code-signing/keys/${enc(keyID)}/exchange`, body, idempotencyKey);

export const listCodeSigningKeys = (signal?: AbortSignal) => req<CodeSigningKeyList>("/api/v1/code-signing/keys", { signal });

export const setCodeSigningKeyState = (keyID: string, disabled: boolean, body: CodeSigningKeyStateRequest, idempotencyKey?: string) =>
  mutate<CodeSigningKeyStatus>("POST", `/api/v1/code-signing/keys/${enc(keyID)}/${disabled ? "disable" : "enable"}`, body, idempotencyKey);

export const listSigningsByKey = (keyID: string, signal?: AbortSignal) =>
  req<CodeSigningIdentityList>(`/api/v1/code-signing/identities?key_id=${enc(keyID)}`, { signal });

export const listSSHKRLAdoptions = (signal?: AbortSignal) => req<SSHKRLAdoptionList>("/api/v1/ssh/krl/adoptions", { signal });

export const getSSHKRLAdoption = (id: string, signal?: AbortSignal) => req<SSHKRLAdoptionRecord>(`/api/v1/ssh/krl/adoptions/${enc(id)}`, { signal });

export const resetSSHKRLAdoption = (id: string, body: SSHKRLResetRequest, idempotencyKey?: string) =>
  mutate<SSHKRLReset>("POST", `/api/v1/ssh/krl/adoptions/${enc(id)}/reset`, body, idempotencyKey);

/** Sends the predecessor's binary list as the body. A first call opens the approval
 * (or, with confirmSHA256, adopts alone); the call with approvalRequestID adopts. */
export const adoptSSHKRL = (list: Blob, options: { approvalRequestID?: string; confirmSHA256?: string }, idempotencyKey: string) => {
  const query = new URLSearchParams();
  if (options.approvalRequestID) query.set("approval_request_id", options.approvalRequestID);
  if (options.confirmSHA256) query.set("confirm_sha256", options.confirmSHA256);
  const suffix = query.size > 0 ? `?${query.toString()}` : "";
  return req<SSHKRLAdoption>(`/api/v1/ssh/krl/adoptions${suffix}`, {
    method: "POST",
    headers: { "Content-Type": "application/octet-stream", "Idempotency-Key": idempotencyKey },
    body: list,
  });
};
