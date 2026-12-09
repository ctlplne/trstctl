import { constants } from "node:fs";
import { open } from "node:fs/promises";

export async function localSetupLink() {
  const path = process.env.TRSTCTL_E2E_SETUP_LINK_FILE;
  if (!path) throw new Error("Set TRSTCTL_E2E_SETUP_LINK_FILE to the owner-only setup link from a fresh local installation.");
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  let value: string;
  try {
    const metadata = await file.stat();
    if (!metadata.isFile() || (metadata.mode & 0o077) !== 0 || (process.getuid && metadata.uid !== process.getuid())) {
      throw new Error("The setup link needs an owner-only regular file.");
    }
    value = (await file.readFile("utf8")).trim();
  } finally {
    await file.close();
  }
  if (!URL.canParse(value)) throw new Error("The setup link file must contain one URL.");
  const url = new URL(value);
  const code = new URLSearchParams(url.hash.slice(1)).get("code");
  if (
    url.protocol !== "https:" ||
    !["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) ||
    url.pathname !== "/setup" ||
    url.username ||
    url.password ||
    !code
  ) {
    throw new Error("A fresh local HTTPS setup link is required.");
  }
  return { origin: url.origin, code };
}
