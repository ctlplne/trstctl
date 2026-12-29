// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"regexp"
	"slices"
	"strings"
)

var discoveryCTFetch = regexp.MustCompile(`^ctmonitor: GET /ct/v1/(?:get-sth|get-entries): (unreachable|timeout|dns_failed|tls_failed|blocked_by_egress_policy|http_status_[1-5][0-9]{2})$`)

// What a Certificate Transparency run says failed. Each is a fixed sentence, so
// that it names the cause without repeating anything the log or the network said.
const (
	ctUnreachable = "no connection to the CT log. Check the log URL, and that the control plane can reach that host and port"
	ctTimeout     = "the CT log did not answer in time. Check that it is running, then run the source again"
	ctDNSFailed   = "the CT log's host name did not resolve. Check the log URL and the control plane's DNS"
	ctTLSFailed   = "the CT log's certificate is not trusted (TLS failed). If your own CA signed it, " +
		"add that CA's certificate to the source (ca_bundle_pem)"
	ctEgressBlocked = "the CT log address is not allowed by the egress policy. For a log on a private network, " +
		"set allow_private_endpoint and private_egress_cidrs on the source"
	ctNotALog        = "the address answered, but not like a CT log (RFC 6962). Give the log's base URL, without /ct/v1"
	ctAlertFailed    = "the log was read, but its findings could not be recorded. Run the source again"
	ctNotOnAllowlist = "the CT log host is not on the operator's egress allowlist"
	ctAddressRefused = "the CT log address was refused. It must be an https URL that the control plane may reach"
)

var ctFixedDiagnostics = []string{
	ctUnreachable, ctTimeout, ctDNSFailed, ctTLSFailed, ctEgressBlocked, ctNotALog, ctAlertFailed,
	ctNotOnAllowlist, ctAddressRefused,
}

var ctHTTPDiagnostic = regexp.MustCompile(`^the CT log answered HTTP [1-5][0-9]{2}\. Check the log's base URL and that the log is running$`)

// discoveryCTDiagnostic translates the monitor's closed set of reasons. It is
// stable: a stored sentence reads back as itself.
func discoveryCTDiagnostic(detail string) string {
	if slices.Contains(ctFixedDiagnostics, detail) || ctHTTPDiagnostic.MatchString(detail) {
		return detail
	}
	if match := discoveryCTFetch.FindStringSubmatch(detail); match != nil {
		if code, found := strings.CutPrefix(match[1], "http_status_"); found {
			return "the CT log answered HTTP " + code + ". Check the log's base URL and that the log is running"
		}
		return map[string]string{
			"unreachable": ctUnreachable, "timeout": ctTimeout, "dns_failed": ctDNSFailed,
			"tls_failed": ctTLSFailed, "blocked_by_egress_policy": ctEgressBlocked,
		}[match[1]]
	}
	switch {
	case detail == "ctmonitor: malformed_response", strings.HasPrefix(detail, "ctmonitor: log "):
		return ctNotALog
	case strings.HasPrefix(detail, `ct_log "`) && strings.Contains(detail, "egress: "):
		return ctNotOnAllowlist
	case strings.HasPrefix(detail, `ct_log "`):
		return ctAddressRefused
	case strings.HasPrefix(detail, "store: "), strings.HasPrefix(detail, "notify: "):
		return ctAlertFailed
	}
	return ""
}

const (
	discoverySettingsRefused = "the source's settings were refused. Check the source configuration, then run it again"
	discoveryNoCollector     = "no collector runs this kind of source on the control plane"
)

var (
	discoverySettingsLimit = regexp.MustCompile(`^(?:NHI cross-surface|NHI behavior|service-account|compromised-credential|api-key) discovery ` +
		`(?:requires [a-z]+|source has [0-9]{1,9} [a-z]+; maximum is [0-9]{1,9}|config may contain credential references, not inline secret values)$`)
	discoverySettingsError = regexp.MustCompile(`^(?:discovery source config is invalid: |decode [A-Za-z0-9 /_-]{1,60} discovery config: |` +
		`(?:NHI|OAuth|service[- ]account|compromised-credential|api-key)\b|providers\[[0-9]+\]|cluster_agent_id |owner_id (?:must|and) )`)
)

// discoverySettingsDiagnostic keeps what a source's own settings check says
// where it names no configured value, and otherwise says where to look.
func discoverySettingsDiagnostic(detail string) string {
	switch {
	case detail == discoverySettingsRefused, detail == discoveryNoCollector, discoverySettingsLimit.MatchString(detail):
		return detail
	case strings.HasPrefix(detail, "no server-side connector is configured for discovery source kind "):
		return discoveryNoCollector
	case discoverySettingsError.MatchString(detail):
		return discoverySettingsRefused
	}
	return ""
}
