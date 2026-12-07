package main

import "trstctl.com/trstctl/internal/license"

func attachEE(lic *license.Manager) bool { return lic.Has("provider_plane") } // the attach seam
