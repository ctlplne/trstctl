package main

import "trstctl.com/trstctl/internal/license"

func other(lic *license.Manager) bool {
	return lic.Has("x") // want `\(\*license.Manager\).Has called in cmd/trstctl/main.go`
}
