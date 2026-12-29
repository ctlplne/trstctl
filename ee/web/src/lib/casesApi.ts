// SPDX-License-Identifier: LicenseRef-trstctl-EE

import { mutate, req } from "@/lib/apiTransport";

const base = "/api/v1/access/cases";

export interface CaseSummary {
  id: string;
  title: string;
  state: "open" | "in_review" | "closed";
  lead: string;
  opened_at: string;
  sessions: number;
  member: boolean;
}

export interface CaseSession {
  id: string;
  linked_by: string;
  withheld?: string;
  target_type?: string;
  target_id?: string;
  holder?: string;
  status?: string;
  recording?: string;
  held?: boolean;
}

export interface CaseDetail {
  id: string;
  title: string;
  state: CaseSummary["state"];
  revision: number;
  lead: string;
  member: boolean;
  reason?: string;
  finding?: string;
  done?: string;
  open_items?: string;
  review_comment?: string;
  reviewed_by?: string;
  single_operator_review?: boolean;
  may_change: boolean;
  may_manage_team: boolean;
  may_release_holds: boolean;
  may_review_alone: boolean;
  people: { subject: string; role: string; cannot_read?: string[] }[];
  sessions: CaseSession[];
  holds: { session_id: string; meaning: string }[];
  evidence: { id: string; installation: string; session_id: string }[];
  looks: { by: string; what: string; refused: string[]; at: string }[];
}

export interface CaseTimeline {
  items: {
    at: string;
    source: string;
    kind: string;
    session_id?: string;
    text: string;
    by?: string;
  }[];
  left_out: string[];
  truncated: boolean;
}

export interface CaseNotes {
  items: {
    id: string;
    body: string;
    author: string;
    whole_team: boolean;
    readers: string[];
    added_at: string;
  }[];
  withheld: number;
}

export interface CaseExport {
  format: string;
  signed: string;
  document: string;
  left_out: string[];
}

export const casesApi = {
  list: () => req<{ items: CaseSummary[] }>(base),
  get: (id: string) => req<CaseDetail>(`${base}/${id}`),
  open: (body: { title: string; reason: string; lead?: string; investigators: string[]; subjects: string[] }) => mutate<{ id: string }>("POST", base, body),
  person: (id: string, body: { subject: string; role: string; remove?: boolean }) => mutate(`POST`, `${base}/${id}/people`, body),
  link: (id: string, sessionID: string) => mutate("POST", `${base}/${id}/sessions`, { session_id: sessionID }),
  unlink: (id: string, sessionID: string) => mutate("DELETE", `${base}/${id}/sessions/${sessionID}`),
  evidence: (id: string, body: unknown) => mutate("POST", `${base}/${id}/evidence`, body),
  timeline: (id: string, output: boolean) => req<CaseTimeline>(`${base}/${id}/timeline?output=${output}`),
  line: (id: string, body: { happened_at: string; text: string }) => mutate("POST", `${base}/${id}/lines`, body),
  notes: (id: string) => req<CaseNotes>(`${base}/${id}/notes`),
  note: (id: string, body: { body: string; readers: string[] }) => mutate("POST", `${base}/${id}/notes`, body),
  hold: (id: string) => mutate("POST", `${base}/${id}/holds`),
  release: (id: string, reason: string) => mutate("DELETE", `${base}/${id}/holds${reason.trim() ? `?${new URLSearchParams({ reason: reason.trim() })}` : ""}`),
  submit: (
    id: string,
    body: {
      finding: string;
      done: string;
      open_items: string;
      revision: number;
    },
  ) => mutate("POST", `${base}/${id}/submit`, body),
  review: (
    id: string,
    body: {
      accept: boolean;
      comment: string;
      holds?: "keep" | "release";
      single_operator: boolean;
      revision: number;
    },
  ) => mutate("POST", `${base}/${id}/review`, body),
  reopen: (id: string, reason: string) => mutate("POST", `${base}/${id}/reopen`, { reason }),
  export: (id: string, recipient: string) => req<CaseExport>(`${base}/${id}/export?recipient=${encodeURIComponent(recipient)}`),
};
