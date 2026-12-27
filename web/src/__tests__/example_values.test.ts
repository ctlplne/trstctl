import { describe, expect, it } from "vitest";

// An example helps a person fill a field as a placeholder. As a value it is sent: a rule that
// allows only example.com, or a destination checked at a made-up address. No form starts with
// one. This reads every source file of the console for a quoted example host or address
// that is not a placeholder.
// The second pattern finds the paid screens, and nothing in a checkout without ee/.
const sources = import.meta.glob(["../{pages,components,lib}/**/*.{ts,tsx}", "../../../ee/web/src/{pages,components,lib}/**/*.{ts,tsx}"], {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

const exampleValue = /["'`][^"'`\n]*(\bexample\.(com|org|net|test|internal)\b|\.internal["':/]|\b10\.0\.0\.\d+|\b192\.0\.2\.\d+)[^"'`\n]*["'`]/;

// Text that is read or copied, never a form's value.
const notForms = [
  /\.(test|stories)\.tsx?$/,
  /\.gen\.ts$/,
  /lib\/(previewData|journeys)\.ts$/, // the preview lab's records and commands to copy
  /pages\/(Protocols|Styleguide|ApiExplorer|CodeSigning)\.tsx$/, // commands and settings to copy, sample text
  /PQCPilots\.tsx$/, // a plan to edit whose targets are marked <like-this>
  /DecoySecretWorkflow\.tsx$/, // makes up the value of a decoy on purpose
];

// A row of a source template that the operator picks by name, to see the expected shape.
const chosenTemplates = /pages\/Discovery\.tsx$/;

describe("form values", () => {
  it("never starts a field with an example", () => {
    const found: string[] = [];
    for (const [file, text] of Object.entries(sources)) {
      if (notForms.some((skip) => skip.test(file))) continue;
      text.split("\n").forEach((line, index) => {
        if (/placeholder/i.test(line) || /^\s*(\/\/|\*|\/\*)/.test(line)) return;
        if (chosenTemplates.test(file) && /hosts: \[/.test(line)) return;
        // A message key is the name of a sentence, not a value.
        if (exampleValue.test(line.replace(/\b(translateNow|t)\("[^"]*"/g, ""))) found.push(`${file}:${index + 1}: ${line.trim()}`);
      });
    }
    expect(Object.keys(sources).length).toBeGreaterThan(100);
    expect(found).toEqual([]);
  });
});
