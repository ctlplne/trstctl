// SPDX-License-Identifier: BUSL-1.1
const path = require("node:path");
const fs = require("node:fs");
const { createRequire } = require("node:module");

async function uploadBuild(client, name, archive) {
  const receipt = await client.uploadArtifact(name, [archive], path.dirname(archive), { compressionLevel: 1 });
  if (!Number.isSafeInteger(receipt.id) || receipt.id <= 0 || !(receipt.size > 0)) {
    throw new Error("GitHub returned no artifact ID or uploaded bytes for the build");
  }
  console.log(`Uploaded ${name} as artifact ${receipt.id} (${receipt.size} bytes)`);
  return receipt.id;
}

if (require.main === module) {
  // Resolve the official client alongside the pinned image's uploader.
  const imageRequire = createRequire("/opt/oss-fuzz/infra/cifuzz/filestore/github_actions/upload.js");
  const { DefaultArtifactClient } = imageRequire("@actions/artifact");
  uploadBuild(new DefaultArtifactClient(), process.argv[2], process.argv[3])
    .then((id) => fs.appendFileSync(process.env.GITHUB_OUTPUT, `artifact-id=${id}\n`))
    .catch((error) => {
      console.error(error.message);
      process.exitCode = 1;
    });
}

module.exports = { uploadBuild };
