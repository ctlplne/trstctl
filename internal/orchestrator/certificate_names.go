// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"encoding/json"
	"strings"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/discovery/k8stls"
	"trstctl.com/trstctl/internal/store"
)

// IdentitySubjectNames says which names the next certificate of an identity has when no
// certificate request names them. The rules that protect names, the person who approves and
// the job that a host signs all read it here, so that none of them sees another list.
//
// reviewed are the names of an imported certificate whose renewal the identity took over. A
// Kubernetes Secret serves one certificate for every host of its TLS block, which starts with
// the identity's name. targetType is the type of the identity's destination, empty for none.
func IdentitySubjectNames(identity store.Identity, targetType string, reviewed []string) []string {
	if len(reviewed) > 0 {
		return reviewed
	}
	if targetType == relay.KubernetesSecretConnector {
		if hosts := KubernetesTLSHosts(identity.Attributes); len(hosts) > 0 && hosts[0] == identity.Name {
			return hosts
		}
	}
	return []string{identity.Name}
}

// KubernetesTLSHosts reads the hosts a Kubernetes TLS identity serves, in the spelling a
// certificate has them, or nil when the identity records none or they do not validate.
func KubernetesTLSHosts(attributes json.RawMessage) []string {
	var attrs struct {
		Kubernetes json.RawMessage `json:"kubernetes_tls"`
	}
	var recorded struct {
		Hosts []string `json:"hosts"`
	}
	if json.Unmarshal(attributes, &attrs) != nil || json.Unmarshal(attrs.Kubernetes, &recorded) != nil {
		return nil
	}
	hosts, err := k8stls.NormalizeHosts(recorded.Hosts)
	if err != nil {
		return nil
	}
	return hosts
}

// IdentityDeploymentTargetID is the destination that an identity is bound to, or empty.
func IdentityDeploymentTargetID(attributes json.RawMessage) string {
	var attrs map[string]any
	if json.Unmarshal(attributes, &attrs) != nil {
		return ""
	}
	id, _ := attrs["deployment_target_id"].(string)
	return strings.TrimSpace(id)
}
