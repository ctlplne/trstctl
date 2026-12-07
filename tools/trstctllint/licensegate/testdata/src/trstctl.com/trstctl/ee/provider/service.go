package provider

import "trstctl.com/trstctl/internal/license"

func recheck(lic *license.Manager) bool { return lic.Mode("provider_plane") == "enabled" } // ee/ defense in depth
