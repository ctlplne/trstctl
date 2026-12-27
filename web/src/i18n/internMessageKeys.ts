// Build-only helper. The runtime already carries the exact message keys in
// catalog order. Share those strings across lazy chunks, keeping the same
// string API for dynamic keys, interpolation and pseudo-locales.
import ts from "typescript";
import { orderedMessageKeys } from "./catalog.en-US.runtime.gen.ts";

const binding = "__trstctlCatalogKeys";

const positionsOf = (keys: readonly string[]) => new Map(keys.map((key, index) => [key, index]));
const corePositions = positionsOf(orderedMessageKeys);

/** laterKeys are the message IDs that follow the Core's in the running console. */
export function createKeyInterner(laterKeys: readonly string[] = []) {
  const positions = laterKeys.length ? positionsOf([...orderedMessageKeys, ...laterKeys]) : corePositions;
  return (code: string, id: string) => internMessageKeys(code, id, positions);
}

export function internMessageKeys(code: string, id: string, positions = corePositions): string | null {
  if (code.includes(binding) || !/\b(?:t|translateNow|formatMessage)\s*\(/.test(code)) return null;
  const source = ts.createSourceFile(id, code, ts.ScriptTarget.Latest, false);
  const parts: string[] = [];
  let offset = 0;
  function visit(node: ts.Node) {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && /^(t|translateNow|formatMessage)$/.test(node.expression.text)) {
      const arg = node.arguments[0];
      if (arg && ts.isStringLiteral(arg)) {
        const index = positions.get(arg.text);
        if (index !== undefined) {
          parts.push(code.slice(offset, arg.getStart(source)), `${binding}[${index}]`);
          offset = arg.end;
        }
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
  if (!parts.length) return null;
  parts.push(code.slice(offset), `\nimport { catalogKeys as ${binding} } from "@/i18n/messages";\n`);
  return parts.join("");
}
