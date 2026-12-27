// SPDX-License-Identifier: BUSL-1.1

import { readFileSync } from "node:fs";
import ts from "typescript";

/** The message IDs of one catalog source, in the order of its runtime catalog. */
export function catalogKeysOf(file) {
  return catalogEntriesOf(file).map(({ key }) => key);
}

export function catalogEntriesOf(file) {
  const source = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const entries = [];
  for (const statement of source.statements) {
    if (!ts.isVariableStatement(statement)) continue;
    for (const declaration of statement.declarationList.declarations) {
      if (!ts.isIdentifier(declaration.name) || declaration.name.text !== "messages") continue;
      let initializer = declaration.initializer;
      while (initializer && (ts.isAsExpression(initializer) || ts.isSatisfiesExpression(initializer))) initializer = initializer.expression;
      for (const property of initializer && ts.isObjectLiteralExpression(initializer) ? initializer.properties : []) {
        if (!ts.isPropertyAssignment(property) || !ts.isStringLiteralLike(property.name)) continue;
        const value = ts.isObjectLiteralExpression(property.initializer)
          ? property.initializer.properties.find((field) => ts.isPropertyAssignment(field) && field.name.getText(source) === "defaultMessage")
          : undefined;
        entries.push({ key: property.name.text, value: value && ts.isStringLiteralLike(value.initializer) ? value.initializer.text : "" });
      }
    }
  }
  return entries;
}
