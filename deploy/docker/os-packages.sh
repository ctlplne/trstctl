#!/bin/sh
# SPDX-License-Identifier: BUSL-1.1
#
# Write the list of the base system's packages in an image, from the package
# database that the image holds, and say where their license texts and their
# source are.
#
# Usage: os-packages.sh <version> <root of the package database> <out file>
set -eu

version="${1:?usage: os-packages.sh <version> <root> <out>}"
root="${2:?usage: os-packages.sh <version> <root> <out>}"
out="${3:?usage: os-packages.sh <version> <root> <out>}"
archive="trstctl_${version#v}_os-source.tar.gz"

list=""
if [ -f "$root/lib/apk/db/installed" ]; then
	system=Alpine
	# A virtual package, whose name starts with a dot, holds no file.
	list="$(awk -F: '
		/^P:/ { name = $2 } /^V:/ { version = $2 } /^L:/ { license = substr($0, 3) } /^o:/ { origin = $2 }
		function flush() {
			if (name != "" && name !~ /^[.]/) printf "%s=%s (source %s) %s\n", name, version, origin, license
			name = ""; origin = ""; license = ""
		}
		/^$/ { flush() }
		END { flush() }
	' "$root/lib/apk/db/installed" | LC_ALL=C sort)"
elif [ -f "$root/var/lib/dpkg/status" ] || [ -d "$root/var/lib/dpkg/status.d" ]; then
	system=Debian
	list="$(
		for file in "$root/var/lib/dpkg/status" "$root/var/lib/dpkg/status.d"/*; do
			case "$file" in (*.md5sums) continue ;; esac
			[ -f "$file" ] || continue
			awk '
				function flush() {
					if (name != "" && removed == 0)
						printf "%s=%s (source %s %s)\n", name, version, (source == "" ? name : source), (built == "" ? version : built)
					name = ""; source = ""; built = ""; removed = 0
				}
				$1 == "Package:" { flush(); name = $2 }
				$1 == "Version:" { version = $2 }
				$1 == "Source:" { source = $2; built = $3; gsub(/[()]/, "", built) }
				$1 == "Status:" && $NF != "installed" { removed = 1 }
				/^$/ { flush() }
				END { flush() }
			' "$file"
		done | LC_ALL=C sort
	)"
fi
[ -n "$list" ] || { echo "os-packages.sh: no package database under $root" >&2; exit 1; }

mkdir -p "$(dirname "$out")"
{
	printf '%s packages in this image (name=version, source package).\n\n' "$system"
	if [ "$system" = Debian ]; then
		printf 'Each package keeps its license text in this image, in /usr/share/doc/<package>/copyright.\n'
		printf 'Common license texts are in /usr/share/common-licenses/.\n'
	else
		printf 'The license of each package is named after it. Alpine ships no license files in the image;\n'
		printf 'the texts are in the sources.\n'
	fi
	printf '\nSource of the GPL and LGPL packages: the release that published this image publishes\n'
	printf '%s beside it, on the same page and at no charge. It holds the exact\n' "$archive"
	printf 'source and build files of those versions, so that you can take it into a network\n'
	printf 'without internet access together with the image.\n\n'
	printf '%s\n' "$list"
	printf '\nThe trust list /etc/ssl/certs/ca-certificates.crt is Mozilla'"'"'s list of certification\n'
	printf 'authorities (MPL-2.0), taken from the Alpine package ca-certificates-bundle and filtered\n'
	printf 'by trstctl. The list is its own source.\n'
} >"$out"
