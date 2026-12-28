// SPDX-License-Identifier: LicenseRef-trstctl-EE

package device

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/connector"
)

// Settings are what a destination says about keys in its HSM.
type Settings struct {
	Storage, Vendor, Partition, Key, DeviceGroup string
	DeviceCommands, Paired                       bool
	Overlap                                      time.Duration
}

const DefaultOverlapDays = 7

// objectWord is a name that may stand in a command on a device.
var objectWord = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)

// ParseSettings reads and checks the settings of a destination.
func ParseSettings(config []byte) (Settings, error) {
	var in struct {
		KeyStorage     string `json:"key_storage"`
		Vendor         string `json:"hsm_vendor"`
		Partition      string `json:"hsm_partition"`
		Key            string `json:"hsm_key_type"`
		DeviceGroup    string `json:"hsm_device_group"`
		OverlapDays    *int   `json:"hsm_overlap_days"`
		DeviceCommands bool   `json:"hsm_device_commands"`
		PeerEndpoint   string `json:"peer_endpoint"`
		KeyGeneration  string `json:"key_generation"`
	}
	if err := json.Unmarshal(config, &in); err != nil {
		return Settings{}, errors.New("the settings of the HSM must be text, \"hsm_overlap_days\" a number and \"hsm_device_commands\" true or false")
	}
	out := Settings{Storage: in.KeyStorage, Vendor: in.Vendor, Partition: in.Partition, Key: in.Key, DeviceGroup: in.DeviceGroup,
		DeviceCommands: in.DeviceCommands, Paired: strings.TrimSpace(in.PeerEndpoint) != "", Overlap: DefaultOverlapDays * 24 * time.Hour}
	if out.Key == "" {
		out.Key = "rsa-2048"
	}
	switch {
	case out.Storage != connector.KeyStorageOnboardHSM && out.Storage != connector.KeyStorageNetworkHSM:
		return out, errors.New("\"key_storage\" is \"onboard_hsm\" or \"network_hsm\"")
	case out.Storage == connector.KeyStorageOnboardHSM && (out.Vendor != "" || out.Partition != ""):
		return out, errors.New("the onboard card takes no \"hsm_vendor\" and no \"hsm_partition\"")
	case out.Storage == connector.KeyStorageNetworkHSM && out.Vendor == "":
		return out, errors.New("a network HSM needs \"hsm_vendor\": luna, nshield, dpod, cloudhsm, smartkey, azure, atos or ibm")
	case out.Partition != "" && !objectWord.MatchString(out.Partition):
		return out, errors.New("\"hsm_partition\" is a partition name of letters, digits, dot, dash and underscore")
	case out.Partition != "" && !out.DeviceCommands:
		return out, errors.New("a named partition needs \"hsm_device_commands\": F5 documents it only for the command line (" + pageNetKeys + "). Without it the device takes its first partition")
	case out.DeviceGroup != "" && (!objectWord.MatchString(out.DeviceGroup) || !out.Paired):
		return out, errors.New("\"hsm_device_group\" names the device group of a pair, given with \"peer_endpoint\"")
	case in.KeyGeneration != "":
		return out, errors.New("remove \"key_generation\": \"key_storage\" already says where the device makes the key")
	}
	if in.OverlapDays != nil {
		if *in.OverlapDays < 1 || *in.OverlapDays > 365 {
			return out, errors.New("\"hsm_overlap_days\" is 1 to 365")
		}
		out.Overlap = time.Duration(*in.OverlapDays) * 24 * time.Hour
	}
	return out, nil
}

func (s Settings) Plan() connector.HSMPlan {
	return connector.HSMPlan{Storage: s.Storage, Vendor: s.Vendor, Partition: s.Partition, Key: s.Key,
		DeviceGroup: s.DeviceGroup, DeviceCommands: s.DeviceCommands}
}

func settingsOfPlan(p connector.HSMPlan, paired bool) Settings {
	return Settings{Storage: p.Storage, Vendor: p.Vendor, Partition: p.Partition, Key: p.Key, DeviceGroup: p.DeviceGroup,
		DeviceCommands: p.DeviceCommands, Paired: paired}
}

// ObjectBases are the names that the certificate objects of a destination start
// with: its object name, or else its profile, and that of the second unit.
func ObjectBases(config []byte) []string {
	var in struct {
		Profile    string `json:"client_ssl_profile"`
		Object     string `json:"object_name"`
		PeerObject string `json:"peer_object_name"`
	}
	if json.Unmarshal(config, &in) != nil {
		return nil
	}
	base := in.Object
	if base == "" {
		base = in.Profile
	}
	return []string{base, in.PeerObject}
}

var certificateMark = regexp.MustCompile(`^[0-9a-f]{12}(\.chain)?\.crt$`)

// OwnCertificate reports whether name is a certificate object that trstctl
// gives under one of these bases.
func OwnCertificate(name string, bases ...string) bool {
	for _, base := range bases {
		if rest, ok := strings.CutPrefix(strings.TrimPrefix(name, "/Common/"), base+"-"); base != "" && ok && certificateMark.MatchString(rest) {
			return true
		}
	}
	return false
}
