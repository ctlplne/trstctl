import { describe, expect, it } from "vitest";
import { readWaiting, waitingRequestID, waitingRequestInText } from "@/lib/approvalWaiting";

const id = "0f8fad5b-d9cb-469f-a165-70867728950e";
const raw = `dual control: approval_required:policy-1 request_id=${id} intent_digest=sha256:ab: a distinct approver must approve`;

const sources = import.meta.glob("../{pages,components}/**/*.{ts,tsx}", { query: "?raw", import: "default", eager: true }) as Record<string, string>;

describe("a step that waits for an approval", () => {
  it("is read from the refusal, whether it names the request in a field or in its text", () => {
    expect(readWaiting(JSON.stringify({ detail: raw }))).toEqual({ requestId: id, deciders: [] });
    expect(readWaiting(JSON.stringify({ detail: "words", approval_request_id: id, deciders: ["Ben"] }))).toEqual({ requestId: id, deciders: ["Ben"] });
    expect(waitingRequestID(new Error(raw))).toBe(id);
  });

  it("is not claimed for a request that nobody can approve any more", () => {
    expect(readWaiting(JSON.stringify({ approval_request_id: id, approval_status: "denied" }))).toBeNull();
    expect(readWaiting(JSON.stringify({ detail: "denied by policy" }))).toBeNull();
  });

  it("is not parsed by any page on its own, which would show the raw text of a new one", () => {
    const own = Object.entries(sources).filter(([, text]) => /approval_required:|dual control:\s*approval/i.test(text));
    expect(own.map(([path]) => path)).toEqual([]);
  });
});

describe("the console's waiting sentence", () => {
  it("is recognized by the request it names", () => {
    expect(waitingRequestInText(`Waiting for approval. Ben can decide it on the Approvals page (request ${id}). (HTTP 403)`)).toBe(id);
    expect(waitingRequestInText("The key could not be made.")).toBeNull();
  });
});
