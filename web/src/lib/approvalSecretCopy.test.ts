import { describe, expect, it } from "vitest";
import { approvalActionText } from "@/lib/approvalActions";
import { translateNow } from "@/i18n/I18nProvider";
import type { MessageKey } from "@/i18n/messages";

describe("secret requests in words an approver can use", () => {
  for (const action of ["create", "rotate", "recover", "delete", "undelete"] as const) {
    it(`says that nothing has happened yet for a secret ${action}`, () => {
      const text = approvalActionText({ resource_kind: "secret", action });
      expect(text).toBeDefined();
      const [title, consequence] = text!;
      expect(translateNow(title as MessageKey, { resource: "db/password" })).toContain("db/password");
      expect(translateNow(consequence as MessageKey)).toMatch(/Nothing has (changed|been (created|deleted|restored)) yet/);
      expect(translateNow(consequence as MessageKey)).toMatch(/If you deny/);
    });
  }
});
