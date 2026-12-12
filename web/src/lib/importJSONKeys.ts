// JSON.parse keeps only the final spelling of a duplicate object key. Check
// the validated source text too, so the operator's reviewed name list cannot
// differ from the bytes in the selected file before the request is sent.
export function rejectDuplicateImportJSONKeys(raw: string, invalid: string, duplicate: string): void {
  let index = 0;
  const whitespace = () => {
    while (/\s/.test(raw[index] ?? "") && index < raw.length) index += 1;
  };
  const stringToken = (decode: boolean): string => {
    const start = index;
    index += 1;
    while (index < raw.length) {
      if (raw[index] === "\\") {
        index += 2;
      } else if (raw[index] === '"') {
        index += 1;
        return decode ? (JSON.parse(raw.slice(start, index)) as string) : "";
      } else {
        index += 1;
      }
    }
    throw new Error(invalid);
  };
  const value = (): void => {
    whitespace();
    if (raw[index] === "{") {
      index += 1;
      whitespace();
      const seen = new Set<string>();
      while (raw[index] !== "}") {
        const key = stringToken(true);
        if (seen.has(key)) throw new Error(duplicate);
        seen.add(key);
        whitespace();
        index += 1; // JSON.parse already validated ':' at this position.
        value();
        whitespace();
        if (raw[index] !== ",") break;
        index += 1;
        whitespace();
      }
      index += 1;
    } else if (raw[index] === "[") {
      index += 1;
      whitespace();
      while (raw[index] !== "]") {
        value();
        whitespace();
        if (raw[index] !== ",") break;
        index += 1;
      }
      index += 1;
    } else if (raw[index] === '"') {
      stringToken(false);
    } else {
      while (index < raw.length && !/[\s,\]}]/.test(raw[index] ?? "")) index += 1;
    }
  };
  value();
}
