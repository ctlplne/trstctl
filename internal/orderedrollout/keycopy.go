// SPDX-License-Identifier: BUSL-1.1

package orderedrollout

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/envoy"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// A copy of a private key is allowed by the administrator of the host that makes
// it, for named certificate names, one receiving agent and one device. These
// definitions are shared by the agents, which decide, and the control plane,
// which only says what the administrator would have to write.

// KeyCopyGrant allows copies of the keys of certificates with these names.
type KeyCopyGrant struct {
	// CertificateNames are the names (DNS names, IP addresses, mail addresses,
	// URIs) that the certificate may carry. A certificate with a name that is
	// not listed is not covered.
	CertificateNames []string `json:"certificate_names"`
	// Device is where the receiver may put the key, as CopyDevice writes it.
	Device    string            `json:"device"`
	Receivers []KeyCopyReceiver `json:"receivers"`
}

// KeyCopyReceiver is one agent that may receive a copy.
type KeyCopyReceiver struct {
	Agent string `json:"agent"`
	// Pin is the receiver key of that agent, as "trstctl-agent key-copy pin"
	// prints it on its host. Only that key gets a copy. It is required: the
	// control plane runs the CA behind an agent's name, so without a pin its
	// word would decide who receives the key.
	Pin string `json:"pin"`
}

// KeyCopyEntry is the profile entry that allows one receiver. Without a pin it
// shows where the pin goes.
func KeyCopyEntry(names []string, device, agent, pin string) string {
	if pin == "" {
		pin = "sha256:PIN-FROM-THAT-HOST"
	}
	raw, err := json.Marshal(KeyCopyGrant{CertificateNames: names, Device: device, Receivers: []KeyCopyReceiver{{Agent: agent, Pin: pin}}})
	if err != nil {
		return ""
	}
	return string(raw)
}

// CertificateNames are the names of a certificate that an entry has to list.
func CertificateNames(info certinfo.Info) []string {
	var names []string
	for _, name := range slices.Concat([]string{info.CommonName}, info.DNSNames, info.IPAddresses, info.EmailAddresses, info.SmtpUTF8Mailboxes, info.URIs) {
		if name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// CopyDevice says where a destination's settings put a copy of a private key.
// For a device that an agent reaches over the network it is the management
// address, host and port; both addresses of a pair; and for a cloud store also
// the account, project or location that the settings choose there. For a server
// that the agent installs on itself it is "local/" and the listener's host and
// port. Envoy gets the key at an address on that host instead of from a file, so
// there "/envoy/" and its loopback port follow.
func CopyDevice(connectorType string, config []byte, verifyAddress string) (string, error) {
	if !connector.IsRelayVantageFamily(connectorType) {
		host, port, err := net.SplitHostPort(strings.TrimSpace(verifyAddress))
		if err != nil || host == "" || port == "" || !plainDevicePart(host+port) {
			return "", errors.New("this destination has no listener address (host:port), so no permission can name it")
		}
		device := "local/" + net.JoinHostPort(strings.ToLower(host), port)
		if connectorType != "envoy" {
			return device, nil
		}
		at, err := envoyAddress(config)
		if err != nil {
			return "", err
		}
		return device + "/envoy/" + at, nil
	}
	var settings struct {
		Endpoint     string `json:"endpoint"`
		PeerEndpoint string `json:"peer_endpoint"`
		Region       string `json:"region"`
		AccessKeyID  string `json:"access_key_id"`
		Project      string `json:"project"`
		Location     string `json:"location"`
	}
	if json.Unmarshal(config, &settings) != nil {
		return "", errors.New("the settings of this destination cannot be read")
	}
	first, err := managementHostPort(settings.Endpoint)
	if err != nil {
		return "", err
	}
	addresses := []string{first}
	if strings.TrimSpace(settings.PeerEndpoint) != "" {
		peer, err := managementHostPort(settings.PeerEndpoint)
		if err != nil {
			return "", err
		}
		addresses = append(addresses, peer)
		slices.Sort(addresses)
	}
	device := strings.Join(addresses, "+")
	var scope []string
	switch connectorType {
	case "aws-acm":
		scope = []string{settings.Region, settings.AccessKeyID}
	case "gcp-certificate-manager":
		scope = []string{settings.Project, settings.Location}
	}
	for _, part := range scope {
		if !plainDevicePart(part) || strings.ContainsAny(part, "/+") {
			return "", errors.New("the settings of this destination name an account or project that cannot be written into a permission")
		}
		device += "/" + part
	}
	return device, nil
}

// envoyAddress is where Envoy takes the key: the port alone for 127.0.0.1, host
// and port for another loopback name or address. A path or query is refused,
// because it would choose what behind the port gets the key.
func envoyAddress(config []byte) (string, error) {
	bad := errors.New("this Envoy destination has no address that a permission can name: use http://127.0.0.1:port with nothing after the port")
	var settings struct {
		Endpoint string `json:"endpoint"`
	}
	if json.Unmarshal(config, &settings) != nil || strings.ContainsRune(settings.Endpoint, '#') {
		return "", bad
	}
	u, err := url.Parse(settings.Endpoint)
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || (u.Path != "" && u.Path != "/") ||
		(u.Scheme != "https" && u.Scheme != "http") || !envoy.IsLoopbackHost(u.Hostname()) || !plainDevicePart(u.Hostname()) {
		return "", bad
	}
	if u.Hostname() == "127.0.0.1" {
		return portOf(u), nil
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), portOf(u)), nil
}

func portOf(u *url.URL) string {
	switch {
	case u.Port() != "":
		return u.Port()
	case u.Scheme == "http":
		return "80"
	}
	return "443"
}

// managementHostPort reads the host and port that a management address leads to.
// An address whose parts could be read as another one is refused, and so is one
// without TLS beyond this machine: the permission does not say how the key
// travels.
func managementHostPort(endpoint string) (string, error) {
	bad := errors.New("this destination has no management address that a permission can name: use https://host or https://host:port")
	endpoint = strings.TrimSpace(endpoint)
	if !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.Scheme != "https" && (u.Scheme != "http" || !envoy.IsLoopbackHost(u.Hostname()))) ||
		u.Hostname() == "" || !plainDevicePart(u.Hostname()) {
		return "", bad
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), portOf(u)), nil
}

// plainDevicePart keeps a device to characters that a person can copy into a
// command and a profile without quoting surprises.
func plainDevicePart(s string) bool {
	return s != "" && len(s) <= 255 && strings.IndexFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("._:-", r)
	}) < 0
}
