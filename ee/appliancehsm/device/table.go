// SPDX-License-Identifier: LicenseRef-trstctl-EE

// Package device renews certificates whose private keys are made in the
// HSM of an F5 BIG-IP, on the device's onboard FIPS card or in a network HSM.
//
// The device makes the key and returns only a certificate request; the
// certificate is installed against that key after the device was asked again
// that the key is in hardware. What combination is offered follows the pages of
// F5 that the table below names. What F5 does not document is refused.
package device

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/connector"
)

// The F5 pages that the table rests on.
const (
	pageFIPS    = "https://techdocs.f5.com/en-us/bigip-17-1-0/f5-platforms-fips-administration/hardware-hsm-setup-and-administration.html"
	pageSync    = "https://techdocs.f5.com/en-us/bigip-17-1-2/f5-platforms-fips-administration/hardware-hsm-setup-and-administration/embedded-hsm-init-sync.html"
	pageNetSet  = "https://techdocs.f5.com/en-us/bigip-16-1-2/big-ip-system-and-net-hsm-implementation/setting-up-the-network-hsm.html"
	pageNetKeys = "https://techdocs.f5.com/en-us/bigip-17-0-0/big-ip-system-and-net-hsm-implementation/managing-external-hsm-keys-for-ltm-nethsm.html"
	pageLuna    = "https://techdocs.f5.com/en-us/bigip-16-0-0/big-ip-system-and-safenet-luna-sa-hsm-implementation/implementing-the-safenet-luna-hsm-with-big-ip-systems.html"
	pageNShield = "https://techdocs.f5.com/en-us/bigip-16-0-0/big-ip-system-and-nshield-hsm-implementation/managing-external-hsm-keys-for-ltm.html"
)

// Row is one HSM and what F5 documents for it.
type Row struct {
	Storage string `json:"key_storage"`
	Vendor  string `json:"vendor,omitempty"`
	Name    string `json:"name"`
	// DeviceVendor is how "sys crypto fips external-hsm" names the vendor.
	DeviceVendor string `json:"-"`
	// PairRefused says why a pair is not offered; empty offers it.
	PairRefused string   `json:"pair_refused,omitempty"`
	PairHow     string   `json:"pair_how,omitempty"`
	Keys        []string `json:"keys"`
	// KeyNote says what is left out of Keys and why.
	KeyNote string `json:"key_note,omitempty"`
	Removal string `json:"removal"`
	Page    string `json:"page"`
}

const (
	removedFromCard = "Deleting the key on the BIG-IP removes it from the card as well."
	staysInHSM      = "Deleting on the BIG-IP leaves the key in the HSM. trstctl lists it until the HSM's administrator has removed it."
)

var (
	rsaKeys = []string{"rsa-2048", "rsa-4096"}
	allKeys = []string{"rsa-2048", "rsa-4096", "ecdsa-p256", "ecdsa-p384", "ecdsa-p521"}
)

const pairUnstated = "F5 documents no way for the two units of a pair to use the same key of this HSM, so a pair is refused."

// table is the one statement of what is offered. The guide prints it and every
// refusal names its page.
var table = []Row{
	{Storage: connector.KeyStorageOnboardHSM, Name: "onboard FIPS card",
		PairHow: "The administrator synchronizes the two cards once at set-up (fips-card-sync); a later key travels with config sync and is read in the second card before it is bound.",
		Keys:    []string{"rsa-2048", "rsa-3072", "rsa-4096", "ecdsa-p256", "ecdsa-p384", "ecdsa-p521"},
		KeyNote: "RSA sizes depend on the model; secp521r1 is not supported on the 10350v-FIPS.", Removal: removedFromCard, Page: pageFIPS},
	{Storage: connector.KeyStorageNetworkHSM, Vendor: "luna", Name: "SafeNet Luna SA", DeviceVendor: "safenet", PairRefused: pairUnstated, Keys: allKeys, Removal: staysInHSM, Page: pageLuna},
	{Storage: connector.KeyStorageNetworkHSM, Vendor: "nshield", Name: "Entrust nShield", DeviceVendor: "thales", Keys: rsaKeys,
		PairHow: "rfs-sync --update and --commit on the unit that made the key, then rfs-sync --update on the other unit.",
		KeyNote: "ECDSA is refused: F5's nShield set-up page says only RSA suites use the HSM, and its interoperability matrix says to use ECDSA.", Removal: staysInHSM, Page: pageNShield},
	{Storage: connector.KeyStorageNetworkHSM, Vendor: "dpod", Name: "SafeNet Data Protection on Demand", DeviceVendor: "safenet", PairRefused: pairUnstated, Keys: rsaKeys,
		KeyNote: "ECDSA is refused: F5's configuration for this service disables it.", Removal: staysInHSM, Page: pageNetSet},
	{Storage: connector.KeyStorageNetworkHSM, Vendor: "cloudhsm", Name: "Amazon CloudHSM (BIG-IP Virtual Edition in AWS only)", DeviceVendor: "auto", PairRefused: pairUnstated, Keys: allKeys, Removal: staysInHSM, Page: pageNetSet},
	{Storage: connector.KeyStorageNetworkHSM, Vendor: "smartkey", Name: "Equinix SmartKey", DeviceVendor: "auto", PairRefused: pairUnstated, Keys: allKeys, Removal: staysInHSM, Page: pageNetSet},
	{Storage: connector.KeyStorageNetworkHSM, Vendor: "azure", Name: "Azure Managed HSM", DeviceVendor: "auto", PairRefused: pairUnstated,
		Keys:    []string{"rsa-2048", "rsa-4096", "ecdsa-p256", "ecdsa-p521"},
		KeyNote: "ECDSA secp384r1 is refused: F5 says it is not supported for Azure Managed HSM.", Removal: staysInHSM, Page: pageNetSet},
	{Storage: connector.KeyStorageNetworkHSM, Vendor: "atos", Name: "Atos Trustway Proteccio", DeviceVendor: "auto", PairRefused: pairUnstated, Keys: allKeys, Removal: staysInHSM, Page: pageNetSet},
	{Storage: connector.KeyStorageNetworkHSM, Vendor: "ibm", Name: "IBM Hyper Protect Crypto Services", DeviceVendor: "auto", PairRefused: pairUnstated, Keys: allKeys, Removal: staysInHSM, Page: pageNetSet},
}

// Table returns the rows.
func Table() []Row { return slices.Clone(table) }

func rowFor(storage, vendor string) (Row, bool) {
	for _, r := range table {
		if r.Storage == storage && r.Vendor == vendor {
			return r, true
		}
	}
	return Row{}, false
}

var modelNumber = regexp.MustCompile(`(?i)\b([ir]?)(\d{4,5})\b`)

// onboardRSA is the RSA sizes that F5's table lists for a model. A model that
// is not recognized gets 2048, which every row of that table has.
func onboardRSA(model string) []string {
	m := modelNumber.FindStringSubmatch(model)
	if m != nil {
		prefix, digits := strings.ToLower(m[1]), m[2]
		switch {
		case prefix == "" && (digits == "10200" || (len(digits) == 4 && (digits[0] == '5' || digits[0] == '7'))):
			return []string{"rsa-2048", "rsa-4096"}
		case prefix == "r" && len(digits) >= 4 && (digits[0] == '5' || strings.HasPrefix(digits, "10")):
			return []string{"rsa-2048", "rsa-3072", "rsa-4096"}
		}
	}
	return []string{"rsa-2048"}
}

// Check refuses what the table does not offer. model is empty where no device
// has been read yet, and then nothing that depends on the model is refused.
func Check(s Settings, model string) (Row, error) {
	row, ok := rowFor(s.Storage, s.Vendor)
	if !ok {
		return Row{}, fmt.Errorf("trstctl does not know the HSM %q; use one of the F5 table: luna, nshield, dpod, cloudhsm, smartkey, azure, atos, ibm", s.Vendor)
	}
	if !slices.Contains(row.Keys, s.Key) {
		note := row.KeyNote
		if note == "" {
			note = "The keys offered are " + strings.Join(row.Keys, ", ") + "."
		}
		return row, fmt.Errorf("%s is not offered for %s. %s (%s)", s.Key, row.Name, note, row.Page)
	}
	if s.Paired {
		if row.PairRefused != "" {
			return row, errors.New(row.PairRefused + " (" + row.Page + ")")
		}
		if s.DeviceGroup == "" {
			return row, errors.New("a pair needs \"hsm_device_group\", the name of its sync-failover device group")
		}
		if !s.DeviceCommands {
			return row, errors.New("a pair needs \"hsm_device_commands\": only a command on each unit can show that the second unit can use the key (" + pageSync + ")")
		}
	}
	if s.Storage == connector.KeyStorageOnboardHSM && model != "" {
		if strings.HasPrefix(s.Key, "rsa-") && !slices.Contains(onboardRSA(model), s.Key) {
			return row, fmt.Errorf("%s is not offered for the onboard card of this model (%s); it takes %s (%s)", s.Key, model, strings.Join(onboardRSA(model), ", "), pageFIPS)
		}
		if s.Key == "ecdsa-p521" && strings.Contains(model, "10350") {
			return row, fmt.Errorf("secp521r1 is not supported on the 10350v-FIPS (%s)", pageFIPS)
		}
	}
	return row, nil
}
