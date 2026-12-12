import type { CBOMCycloneDXExport } from "./api";

export function matchesCycloneDXVersion(doc: CBOMCycloneDXExport, version: CBOMCycloneDXExport["spec_version"]) {
  return doc.spec_version === version && doc.bom?.bomFormat === "CycloneDX" && doc.bom.specVersion === version;
}
