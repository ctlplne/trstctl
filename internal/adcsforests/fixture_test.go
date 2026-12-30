// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import (
	"io/fs"
	"os"
	"testing"

	"trstctl.com/trstctl/internal/eventstest/serving"
)

var databases = serving.Databases{ExtraMigrations: []fs.FS{MigrationsFS()}}

func TestMain(m *testing.M) { os.Exit(databases.Run(m)) }
