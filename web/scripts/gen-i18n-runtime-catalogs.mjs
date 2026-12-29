#!/usr/bin/env node
// Generate the English production catalog from typed messages.ts descriptors.
// The runtime contains ordered IDs and values, without review descriptions.
// Usage: node scripts/gen-i18n-runtime-catalogs.mjs [--check]
// Fail closed on malformed source or stale output; extraction remains separate.

import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { messagesFile, repoRoot, sourceRoots } from "../edition.mjs";

const scriptDirectory = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(scriptDirectory, "..");
const check = process.argv.includes("--check");

const locales = ["en-US"];

function unwrap(expression) {
  let current = expression;
  while (ts.isAsExpression(current) || ts.isSatisfiesExpression(current) || ts.isParenthesizedExpression(current)) {
    current = current.expression;
  }
  return current;
}

function objectLiteral(file, variableName) {
  const sourceText = readFileSync(file, "utf8");
  const source = ts.createSourceFile(file, sourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  for (const statement of source.statements) {
    if (!ts.isVariableStatement(statement)) continue;
    for (const declaration of statement.declarationList.declarations) {
      if (!ts.isIdentifier(declaration.name) || declaration.name.text !== variableName || !declaration.initializer) continue;
      const initializer = unwrap(declaration.initializer);
      if (!ts.isObjectLiteralExpression(initializer)) {
        throw new Error(`${file}: ${variableName} must be an object literal`);
      }
      return initializer;
    }
  }
  throw new Error(`${file}: cannot find ${variableName}`);
}

function literalEntries(file, variableName, valueSelector) {
  const object = objectLiteral(file, variableName);
  const entries = new Map();
  for (const property of object.properties) {
    if (!ts.isPropertyAssignment(property)) {
      throw new Error(`${file}:${property.getStart()}: catalog entries must be property assignments`);
    }
    const name = property.name;
    if (!ts.isStringLiteralLike(name)) {
      throw new Error(`${file}:${name.getStart()}: catalog keys must be string literals`);
    }
    if (entries.has(name.text)) throw new Error(`${file}: duplicate catalog key ${JSON.stringify(name.text)}`);
    const value = valueSelector(property.initializer, name.text);
    entries.set(name.text, value);
  }
  return entries;
}

/** The ordered messages of one catalog source. */
function readMessages(file) {
  return literalEntries(file, "messages", (initializer, key) => {
    const descriptor = unwrap(initializer);
    if (!ts.isObjectLiteralExpression(descriptor)) {
      throw new Error(`${file}: descriptor for ${JSON.stringify(key)} must be an object literal`);
    }
    const defaultProperty = descriptor.properties.find(
      (property) => ts.isPropertyAssignment(property) && ts.isIdentifier(property.name) && property.name.text === "defaultMessage",
    );
    if (!defaultProperty || !ts.isPropertyAssignment(defaultProperty)) {
      throw new Error(`${file}: descriptor for ${JSON.stringify(key)} has no defaultMessage`);
    }
    const value = unwrap(defaultProperty.initializer);
    if (!ts.isStringLiteralLike(value)) {
      throw new Error(`${file}: defaultMessage for ${JSON.stringify(key)} must be a string literal`);
    }
    return value.text;
  });
}

function generateEnglishRuntime(messages) {
  const orderedKeys = [...messages.keys()];
  // Keep the one-byte prefix lengths together. Interleaving them with
  // suffixes breaks up repeated terms before the browser transfer is compressed.
  let prefixLengths = "";
  let previous = "";
  const suffixes = orderedKeys.map((key) => {
    let shared = 0;
    while (shared < previous.length && shared < key.length && previous[shared] === key[shared]) shared++;
    if (shared >= 64) throw new Error(`runtime catalog key prefix exceeds one-byte encoding: ${key}`);
    previous = key;
    prefixLengths += String.fromCharCode(35 + shared);
    return key.slice(shared);
  });
  // Separating the generated hexadecimal endings keeps unrelated hashes
  // from breaking up repeated words in the startup download. Reattach each
  // ending before the next entry uses this key as its prefix.
  const markers = ["@", "%", "~", "^", "¤"].filter((marker) => suffixes.every((suffix) => !suffix.endsWith(marker)));
  if (markers.length < 2) throw new Error("runtime catalog needs two unused hash markers");
  let endings = "";
  const stems = suffixes.map((suffix) =>
    suffix.replace(/(?:[0-9a-f]{10}|[0-9a-f]{6})$/, (ending) => {
      endings += ending;
      return ending.length === 10 ? markers[0] : markers[1];
    }),
  );
  const values = orderedKeys.map((key) => messages.get(key));
  // A single string avoids thousands of quoted array-entry wrappers in the
  // shipped bundle. Pick a separator absent from this exact catalog; fail
  // rather than silently corrupting a future message that uses every choice.
  function packed(items, separators) {
    const separator = separators.find((candidate) => items.every((item) => !item.includes(candidate)));
    if (!separator) throw new Error("runtime catalog needs another collision-free separator");
    return `${JSON.stringify(items.join(separator))}.split(${JSON.stringify(separator)})`;
  }
  return [
    "// Code generated by web/scripts/gen-i18n-runtime-catalogs.mjs.",
    "// DO NOT EDIT. Edit messages.ts and regenerate.",
    "",
    "// Production needs message IDs and values, but not translator descriptions.",
    "// prettier-ignore",
    `const prefixLengths = ${JSON.stringify(prefixLengths)};`,
    "// prettier-ignore",
    `const messageSuffixes = ${packed(stems, ["|", "¤", "§", "¶", "⌁", "◊"])};`,
    "// prettier-ignore",
    `const keyEndings = ${JSON.stringify(endings)};`,
    "let offset = 0;",
    "export const orderedMessageKeys: string[] = [];",
    "for (let index = 0; index < messageSuffixes.length; index++) {",
    "  const shared = prefixLengths.charCodeAt(index) - 35;",
    '  const previous = orderedMessageKeys[orderedMessageKeys.length - 1] ?? "";',
    "  const stem = messageSuffixes[index];",
    `  const length = stem.endsWith(${JSON.stringify(markers[0])}) ? 10 : stem.endsWith(${JSON.stringify(markers[1])}) ? 6 : 0;`,
    "  const suffix = length ? stem.slice(0, -1) + keyEndings.slice(offset, offset + length) : stem;",
    "  offset += length;",
    "  orderedMessageKeys.push(previous.slice(0, shared) + suffix);",
    "}",
    "",
    "// One value for each ID above. The generator enforces exact ordering.",
    "// prettier-ignore",
    // Prefer a single UTF-8 byte between values. The collision check in
    // packed() selects a different separator if translations use it.
    `export const defaultMessageValues = ${packed(values, ["~", "^", "¤", "§", "¶", "⌁", "◊", "|"])};`,
    "",
  ].join("\n");
}

let stale = false;
// One runtime catalog beside each catalog source, so that the Core's never holds a sentence of the paid screens.
const sources = sourceRoots().map((root) => ({ file: messagesFile(root), messages: readMessages(messagesFile(root)) }));
const seen = new Set();
for (const { file, messages } of sources) {
  for (const key of messages.keys()) {
    if (seen.has(key)) throw new Error(`${path.relative(repoRoot, file)}: ${JSON.stringify(key)} is already in the Core catalog`);
    seen.add(key);
  }
}
const outputs = sources.flatMap(({ file, messages }) =>
  locales.map((locale) => ({
    outputFile: path.join(path.dirname(file), `catalog.${locale}.runtime.gen.ts`),
    generated: generateEnglishRuntime(messages),
  })),
);

for (const { outputFile, generated } of outputs) {
  if (check) {
    let current = "";
    try {
      current = readFileSync(outputFile, "utf8");
    } catch {
      // Report the same actionable stale error for missing and changed output.
    }
    if (current !== generated) {
      console.error(`${path.relative(webRoot, outputFile)} is stale; run npm run gen:i18n-runtime`);
      stale = true;
    }
  } else {
    writeFileSync(outputFile, generated);
    console.log(`generated ${path.relative(webRoot, outputFile)}`);
  }
}

if (stale) process.exitCode = 1;
