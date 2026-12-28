// SPDX-License-Identifier: BUSL-1.1

package policy

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

// A policy is tenant-authored code. Give every compile path the same pure
// builtin set so it cannot use the control plane as an HTTP or DNS client.
func restrictedRego(query, filename, module string) *rego.Rego {
	caps := ast.CapabilitiesForThisVersion()
	caps.AllowNet = []string{}
	allowed := caps.Builtins[:0]
	for _, builtin := range caps.Builtins {
		switch builtin.Name {
		case "http.send", "net.lookup_ip_addr", "print", "internal.print", "trace", "opa.runtime", "numbers.range":
			continue
		}
		allowed = append(allowed, builtin)
	}
	caps.Builtins = allowed
	return rego.New(rego.Query(query), rego.Module(filename, module), rego.Capabilities(caps))
}

const lifecyclePackage = "trstctl.policy"

// CheckLifecyclePackage refuses a module that compiles and still decides nothing: trstctl asks
// the package trstctl.policy, and no answer refuses everything. It is for a rule that somebody
// writes, tries or puts in force, not for reading the one that is.
func CheckLifecyclePackage(module string) error {
	parsed, err := ast.ParseModule("trstctl.policy.rego", module)
	if err != nil {
		return nil // the compiler says what is wrong with the text
	}
	if named := strings.TrimPrefix(parsed.Package.Path.String(), "data."); named != lifecyclePackage {
		return fmt.Errorf("policy: the module belongs to `package %s`, so nothing would ask it and every request would be refused; begin it with `package %s`", named, lifecyclePackage)
	}
	return nil
}

// This is a second boundary if a later OPA release introduces a new HTTP
// builtin before its capability list is audited. No policy evaluation may dial.
func denyPolicyHTTP(*http.Transport) http.RoundTripper { return deniedPolicyTransport{} }

type deniedPolicyTransport struct{}

func (deniedPolicyTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("policy: outbound HTTP is disabled")
}
