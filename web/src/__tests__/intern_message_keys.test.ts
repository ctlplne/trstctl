import { describe, expect, it } from "vitest";
import { internMessageKeys } from "@/i18n/internMessageKeys";
import { orderedMessageKeys } from "@/i18n/catalog.en-US.runtime.gen";

describe("production translation calls", () => {
  it("shares the exact first and last keys, including nested calls in JSX", () => {
    const last = orderedMessageKeys.length - 1;
    const source = `const view = <b>{t("${orderedMessageKeys[0]}", { value: translateNow("${orderedMessageKeys[last]}") })}</b>`;
    const result = internMessageKeys(source, "demo.tsx")!;
    expect(result).toContain(`<b>{t(__trstctlCatalogKeys[0], { value: translateNow(__trstctlCatalogKeys[${last}]) })}</b>`);
    expect(result.match(/import \{ orderedMessageKeys as/g)).toHaveLength(1);
  });

  it("preserves every generated key in catalog order", () => {
    const source = orderedMessageKeys.map((key) => `t(${JSON.stringify(key)});`).join("\n");
    const result = internMessageKeys(source, "messages-to-format.ts")!;
    const resolved = [...result.matchAll(/__trstctlCatalogKeys\[(\d+)\]/g)].map(([, index]) => orderedMessageKeys[Number(index)]);
    expect(resolved).toEqual(orderedMessageKeys);
  });

  it("preserves dynamic lookups, unrelated strings, comments and unknown ids", () => {
    const source = `// t("${orderedMessageKeys[0]}")\nconst data = "${orderedMessageKeys[0]}"; t(data); t("unknown.key"); x.t(data);`;
    expect(internMessageKeys(source, "demo.ts")).toBeNull();
  });

  it("does not shadow an existing binding", () => {
    expect(internMessageKeys(`const __trstctlCatalogKeys = []; t("${orderedMessageKeys[0]}")`, "demo.ts")).toBeNull();
  });
});
