/** A file that a scan found is named by its whole path. In a list, the file and its folder say
 * which one it is; the whole path stays in the record. */
export function shortPath(name: string): string {
  if (!name.startsWith("/")) return name;
  const parts = name.split("/").filter(Boolean);
  return parts.length <= 2 ? name : `${parts[parts.length - 1]} (…/${parts[parts.length - 2]})`;
}
