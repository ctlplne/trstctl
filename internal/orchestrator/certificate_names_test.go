// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"encoding/json"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// One list of names serves the rules, the approver and the job, whatever spelling the host
// list of a Kubernetes Secret has.
func TestIdentitySubjectNamesReadEveryHostOfAKubernetesSecret(t *testing.T) {
	const name, further = "one.shop.example.test", "pay.apps.example.test"
	both := []string{name, further}
	for label, tc := range map[string]struct {
		hosts    []string
		target   string
		reviewed []string
		want     []string
	}{
		"plain":                 {hosts: []string{name, further}, target: "k8s_secret", want: both},
		"dot":                   {hosts: []string{name + ".", further + "."}, target: "k8s_secret", want: both},
		"blanks":                {hosts: []string{"  " + name + " ", "\t" + further}, target: "k8s_secret", want: both},
		"capitals":              {hosts: []string{"ONE.shop.example.test", "Pay.Apps.Example.Test"}, target: "k8s_secret", want: both},
		"empty entries":         {hosts: []string{"", " ", name, "", further}, target: "k8s_secret", want: both},
		"repeated":              {hosts: []string{name, name + ".", further, further}, target: "k8s_secret", want: both},
		"another first host":    {hosts: []string{further, name}, target: "k8s_secret", want: []string{name}},
		"not a Secret":          {hosts: []string{name, further}, target: "nginx", want: []string{name}},
		"no destination":        {hosts: []string{name, further}, want: []string{name}},
		"a host does not parse": {hosts: []string{name, "not a host"}, target: "k8s_secret", want: []string{name}},
		"imported names":        {hosts: []string{name}, target: "k8s_secret", reviewed: both, want: both},
	} {
		attributes, err := json.Marshal(map[string]any{"kubernetes_tls": map[string]any{"hosts": tc.hosts}})
		if err != nil {
			t.Fatal(err)
		}
		got := IdentitySubjectNames(store.Identity{Name: name, Attributes: attributes}, tc.target, tc.reviewed)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", label, got, tc.want)
		}
	}
}
