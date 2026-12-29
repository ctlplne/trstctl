#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Build the native installer around the exact executable in the output directory.
set -euo pipefail

directory="${1:?expected the directory containing trstctl-agent.exe}"
version="${2:-}"
installer="${3:-trstctl-agent.msi}"
case "${4:-amd64}" in
	amd64) arch=x64 ;;
	arm64) arch=arm64 ;;
	386) arch=x86 ;;
	*) echo "unsupported Windows installer architecture: $4" >&2; exit 2 ;;
esac
[[ "$installer" =~ ^[a-zA-Z0-9_-]+\.msi$ ]] || { echo 'invalid installer filename' >&2; exit 2; }
source_dir="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$directory"
test -s trstctl-agent.exe
# The installer puts the license files of the program beside it. They are
# written from that program unless the caller has just written them.
if [[ ! -d licenses ]]; then
	"$source_dir/scripts/release/legal-files.sh" "${version:-dev}" licenses trstctl-agent.exe
fi
python3 - "$source_dir/deploy/windows/trstctl-agent.wxs" "$version" "$arch" <<'PY'
from pathlib import Path
import re
import sys
from xml.etree import ElementTree

namespace = "http://schemas.microsoft.com/wix/2006/wi"
template = Path(sys.argv[1]).read_text(encoding="utf-8")
product = ElementTree.fromstring(template).find(f"{{{namespace}}}Product")
version = sys.argv[2] or product.attrib["Version"]
match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.+-]+)?", version)
if not match or any(int(n) > limit for n, limit in zip(match.groups(), (255, 255, 65535))):
    raise SystemExit(f"version {version!r} cannot be encoded as a Windows Installer ProductVersion")
old = f'Version="{product.attrib["Version"]}"'
if template.count(old) != 1:
    raise SystemExit("cannot identify a unique ProductVersion in the WiX template")
new = ".".join(str(int(n)) for n in match.groups())
if sys.argv[3] == "x86":
    template = template.replace('Id="ProgramFiles64Folder"', 'Id="ProgramFilesFolder"')
template = template.replace(old, f'Version="{new}"')

names = sorted(path.name for path in Path("licenses").iterdir())
if not names:
    raise SystemExit("the licenses folder is empty")
folder = '<Directory Id="INSTALLFOLDER" Name="trstctl" />'
feature = '<ComponentGroupRef Id="AgentComponents" />'
marker = '<Feature Id="AgentFeature"'
for anchor in (folder, feature, marker):
    if template.count(anchor) != 1:
        raise SystemExit(f"the WiX template no longer holds {anchor}")
components = "".join(
    f'      <Component Id="Legal{index}" Guid="*">\n'
    f'        <File Id="LegalFile{index}" Name="{name}" Source="licenses/{name}" KeyPath="yes" />\n'
    '      </Component>\n' for index, name in enumerate(names))
template = template.replace(folder, '<Directory Id="INSTALLFOLDER" Name="trstctl">\n'
                            '          <Directory Id="LICENSEFOLDER" Name="licenses" />\n        </Directory>')
template = template.replace(marker, f'<ComponentGroup Id="LegalFiles" Directory="LICENSEFOLDER">\n{components}'
                            f'    </ComponentGroup>\n\n    {marker}')
template = template.replace(feature, feature + '\n      <ComponentGroupRef Id="LegalFiles" />')
ElementTree.fromstring(template.encode("utf-8"))
Path("trstctl-agent.wxs").write_text(template, encoding="utf-8")
PY

candle.exe -nologo -arch "$arch" -out trstctl-agent.wixobj trstctl-agent.wxs
light.exe -nologo -b . -out "$installer" trstctl-agent.wixobj
test -s "$installer"
