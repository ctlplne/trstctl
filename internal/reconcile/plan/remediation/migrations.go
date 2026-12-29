// SPDX-License-Identifier: BUSL-1.1

package remediation

import (
	"embed"
	"io/fs"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// MigrationsFS returns the XREC remediation DDL for the core store's
// feature-neutral extension migration seam. It is registered by the core
// attach seam in every build.
func MigrationsFS() fs.FS { return migrationsFS }
