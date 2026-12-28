// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"strings"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/pluginhost"
)

// admittedModule is what admission verified about one loaded module.
type admittedModule struct {
	id         pluginhost.ModuleID
	provenance pluginhost.Provenance
	grant      pluginhost.Grant
}

var extensionKinds = map[string]string{
	pluginhost.KindConnector: api.ExtensionConnector,
	pluginhost.KindCA:        api.ExtensionCertificateAuthority,
	pluginhost.KindDNS:       api.ExtensionDNS,
}

// extensions lists the admitted modules. A module that fails its check stops the
// server from starting, so there is no refused module to list beside them.
func (s *Server) extensions() []api.SystemExtension {
	if s.plugins == nil {
		return nil
	}
	out := make([]api.SystemExtension, 0, len(s.plugins.admitted))
	for _, module := range s.plugins.admitted {
		rights, limits := grantWords(module.grant)
		out = append(out, api.SystemExtension{Name: module.id.Name, Kind: extensionKinds[module.id.Kind], Version: module.id.Version,
			Digest: module.provenance.Digest, Publisher: module.provenance.Publisher, Rights: rights, Limits: limits,
			TenantID: s.plugins.moduleTenant(module.id)})
	}
	return out
}

// moduleTenant is the one organization that a certificate authority module serves.
func (pm *PluginManager) moduleTenant(id pluginhost.ModuleID) string {
	if id.Kind != pluginhost.KindCA {
		return ""
	}
	return pm.caBindings[id.Name].TenantID
}

// grantWords says a grant: the rights by name, then where each one holds and which
// credentials the host may add to a module's requests.
func grantWords(grant pluginhost.Grant) (rights, limits []string) {
	rights = grantCapabilityStrings(grant)
	for _, capability := range grant.Capabilities() {
		if prefixes := grant.PathPrefixes(capability); len(prefixes) > 0 {
			limits = append(limits, string(capability)+" only for "+strings.Join(prefixes, ", "))
		}
	}
	if modes, declared := grant.CredentialModes(); declared {
		sent := "none"
		if len(modes) > 0 {
			sent = strings.Join(modes, ", ")
		}
		limits = append(limits, "credentials the server may add: "+sent)
	}
	return rights, limits
}
