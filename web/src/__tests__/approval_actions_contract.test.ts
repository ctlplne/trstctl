import { existsSync, readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { translateNow } from "@/i18n/I18nProvider";
import { approvalActionText } from "@/lib/approvalActions";
import type { ApprovalActionKind, ApprovalQueueRow } from "@/lib/approvalQueue";

it("explains every served approval pair and leaves unsupported combinations unavailable", () => {
  const contract = "internal/api/testdata/openapi.golden.json";
  const spec = JSON.parse(readFileSync(existsSync(contract) ? contract : "../" + contract, "utf8"));
  const request = spec.components.schemas.PendingApprovalRequest;
  const operations: Record<string, string[]> = request["x-trstctl-approval-actions"];
  const kinds: ApprovalQueueRow["resource_kind"][] = request.properties.resource_kind.enum;
  const actions: ApprovalActionKind[] = request.properties.action.enum;
  expect(Object.keys(operations).sort()).toEqual([...kinds].sort());
  expect(new Set(Object.values(operations).flat())).toEqual(new Set(actions));
  for (const kind of kinds) {
    for (const action of actions) {
      const label = kind + "/" + action;
      const text = approvalActionText({ resource_kind: kind, action });
      if (!operations[kind].includes(action)) {
        expect(text, label).toBeUndefined();
        continue;
      }
      expect(text, label).toBeDefined();
      if (!text) throw new Error("No review text for " + label);
      const [title, consequence] = text;
      expect(translateNow(title, { resource: "test-target", keyId: "test-target" }), label).toContain("test-target");
      expect(translateNow(consequence).trim(), label).not.toBe("");
    }
  }
});
