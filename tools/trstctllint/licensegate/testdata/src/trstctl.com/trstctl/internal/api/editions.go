package api

import "trstctl.com/trstctl/internal/license"

func editions(lic *license.Manager) license.State { return lic.State() } // allowlisted display file
