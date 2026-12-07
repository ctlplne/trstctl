package pqcmigration

import "trstctl.com/trstctl/internal/license"

func helper(lic *license.Manager) bool { return lic.Has("pqc") } // tests are exempt
