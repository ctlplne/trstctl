package api

import "trstctl.com/trstctl/internal/license"

func handler(lic *license.Manager) bool {
	return lic.Has("x") // want `\(\*license.Manager\).Has called in internal/api/handler.go`
}
