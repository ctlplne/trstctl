// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
)

// Where the key in use lives.
//
// A renewal that carries its own key, or has the appliance make a software
// one, would replace a key that somebody put into a hardware security module
// and report success. So a connector that can ask the device reads this before
// it sends anything, and again directly before it changes the binding. Only a
// software key is replaced. A key in hardware is never replaced. A key whose
// place cannot be read is replaced only where an administrator allowed it for
// that destination.

// KeyStorage says where the key bound to a destination lives.
type KeyStorage string

const (
	// KeySoftware is a key in a file of the device, with or without a passphrase.
	KeySoftware KeyStorage = "software"
	// KeyHardware is a key that the device holds in an HSM.
	KeyHardware KeyStorage = "hardware"
	// KeyUnknown is a key whose place could not be read.
	KeyUnknown KeyStorage = "unknown"
	// KeyNone says that nothing is bound, so nothing would be replaced.
	KeyNone KeyStorage = "none"
)

// What a device said about a key in hardware.
const (
	KeyInFIPSCard    = "fips"
	KeyInNetworkHSM  = "nethsm"
	KeyInHardwareHSM = "hsm"
)

// Why the place of a key could not be read.
const (
	KeyReadForbidden   = "forbidden"    // the account may not read it
	KeyReadNotFound    = "not_found"    // the key object is not there
	KeyReadNoField     = "no_field"     // the answer says nothing about it
	KeyReadUnknownWord = "unknown_word" // the answer uses a word that is not documented
	KeyReadFailed      = "read_failed"  // the read did not succeed
)

// KeyReading is one answer of a device about the key bound to a destination.
// Every field is a closed word or the name of an object, so that it can be kept
// in the history: no other text of the device goes into it.
type KeyReading struct {
	Storage KeyStorage `json:"storage"`
	// Said is where the device says a key in hardware is, and Why the reason
	// for an unknown answer. Both are one of the words above.
	Said string `json:"said,omitempty"`
	Why  string `json:"why,omitempty"`
	// Device is the management host, Binding what serves the key (a profile, a
	// virtual server), and Object the key object.
	Device  string `json:"device,omitempty"`
	Binding string `json:"binding,omitempty"`
	Object  string `json:"object,omitempty"`
	// AllowedFor and BoundTo are set when a permission for a software key is in
	// effect for another object than the one that the work changes.
	AllowedFor string `json:"allowed_for,omitempty"`
	BoundTo    string `json:"bound_to,omitempty"`
}

var keyReadingName = regexp.MustCompile(`^[A-Za-z0-9_.:/~()\[\] -]{0,255}$`)

// Valid reports whether the reading holds only words of the closed sets and
// plain object names. A reading that crossed a boundary is checked with it.
func (r KeyReading) Valid() bool {
	switch r.Storage {
	case KeySoftware, KeyNone:
		if r.Said != "" || r.Why != "" {
			return false
		}
	case KeyHardware:
		if r.Why != "" || (r.Said != KeyInFIPSCard && r.Said != KeyInNetworkHSM && r.Said != KeyInHardwareHSM) {
			return false
		}
	case KeyUnknown:
		if r.Said != "" || keyReadWhy[r.Why] == "" {
			return false
		}
	default:
		return false
	}
	for _, name := range []string{r.Device, r.Binding, r.Object, r.AllowedFor, r.BoundTo} {
		if !keyReadingName.MatchString(name) {
			return false
		}
	}
	return true
}

var keyReadWhy = map[string]string{
	KeyReadForbidden:   "the account may not read it",
	KeyReadNotFound:    "the device shows nothing under the name that is set",
	KeyReadNoField:     "the device's answer does not say where the key is",
	KeyReadUnknownWord: "the device's answer uses a word that trstctl does not know",
	KeyReadFailed:      "the device did not answer the read",
}

func (r KeyReading) subject() string {
	object := "the key"
	if r.Object != "" {
		object = "the key object " + r.Object
	}
	if r.Binding != "" {
		object += ", which " + r.Binding + " serves"
	}
	if r.Device != "" {
		object += " on " + r.Device
	}
	return object
}

// Words says for a person what is bound, where its key lives, that nothing was
// changed, and the ways out. It is empty for an answer that stops nothing.
func (r KeyReading) Words() string {
	switch r.Storage {
	case KeyHardware:
		where := "a hardware security module"
		switch r.Said {
		case KeyInFIPSCard:
			where = "the FIPS card of the device"
		case KeyInNetworkHSM:
			where = "a network HSM"
		}
		return "The device says that " + r.subject() + ", is held in " + where + ". Nothing was changed. " +
			"To renew it, renew it by hand on the device, or, on a BIG-IP, use renewal through the HSM, which needs an " +
			"Enterprise license and its set-up. If a software key is what you want, bind one there yourself first."
	case KeyUnknown:
		why := keyReadWhy[r.Why]
		if why == "" {
			why = keyReadWhy[KeyReadFailed]
		}
		if r.AllowedFor != "" {
			return "trstctl could not read whether " + r.subject() + ", is held in hardware: " + why + ". Nothing was changed. " +
				"A software key is allowed for the object " + r.AllowedFor + " only, and this certificate is bound to the object " +
				r.BoundTo + ". Bind the certificate to the destination again, or set the destination back to " + r.BoundTo +
				" and allow a software key there."
		}
		return "trstctl could not read whether " + r.subject() + ", is held in hardware: " + why + ". Nothing was changed. " +
			"Let the account read key objects and test the destination again, or have an administrator allow a software key " +
			"for this destination."
	}
	return ""
}

// PermissionObject is the object that a permission for a software key of a
// destination is for: the one that its settings name, else its own name. A
// BIG-IP is addressed by profile and slot, which are settings, so there it is
// empty: any work of the destination changes the same place.
func PermissionObject(family string, config json.RawMessage, destinationName string) string {
	if family == "f5" {
		return ""
	}
	if route := RouteFromConfig(config); route != "" {
		return route
	}
	return strings.TrimSpace(destinationName)
}

// OtherPermissionObject returns the object that a permission is for when it is
// not the object that the work changes, and "" when the permission may count.
// permitted is what the control plane says it is for; the settings of the work
// are checked beside it.
func OtherPermissionObject(family string, config json.RawMessage, permitted, changed string) string {
	if family == "f5" {
		return ""
	}
	for _, object := range []string{strings.TrimSpace(permitted), RouteFromConfig(config)} {
		if object != "" && object != strings.TrimSpace(changed) {
			return object
		}
	}
	return ""
}

// NoteOtherObject adds to a refusal for a key that cannot be read that a
// permission is in effect for another object.
func NoteOtherObject(err error, permitted, changed string) {
	var refusal *KeyStorageError
	if permitted != "" && permitted != changed && errors.As(err, &refusal) && refusal.Reading.Storage == KeyUnknown {
		refusal.Reading.AllowedFor, refusal.Reading.BoundTo = PlainKeyName(permitted), PlainKeyName(changed)
	}
}

// ErrKeyStorageRefused is matched by every refusal because of where the key in
// use lives. Nothing was changed when it is returned.
var ErrKeyStorageRefused = errors.New("connector: the key in use may not be replaced by a software key")

// KeyStorageError is that refusal with the answer that caused it.
type KeyStorageError struct{ Reading KeyReading }

func (e *KeyStorageError) Error() string { return "connector: " + e.Reading.Words() }

// Is makes the error match ErrKeyStorageRefused.
func (e *KeyStorageError) Is(target error) bool { return target == ErrKeyStorageRefused }

// CheckKeyStorage is the one rule. softwareAllowed is an administrator's
// permission for a destination whose answer cannot be read; it never counts for
// a key that is known to be in hardware.
func CheckKeyStorage(reading KeyReading, softwareAllowed bool) error {
	switch reading.Storage {
	case KeySoftware, KeyNone:
		return nil
	case KeyUnknown:
		if softwareAllowed {
			return nil
		}
	}
	return &KeyStorageError{Reading: reading}
}

// WorstKeyReading returns the answer that decides for several devices: hardware
// before unknown before software before nothing.
func WorstKeyReading(readings ...KeyReading) KeyReading {
	rank := map[KeyStorage]int{KeyNone: 1, KeySoftware: 2, KeyUnknown: 3, KeyHardware: 4}
	var worst KeyReading
	for _, r := range readings {
		if rank[r.Storage] > rank[worst.Storage] {
			worst = r
		}
	}
	return worst
}

// KeyStorageReader is a connector that can say where the key bound to its
// target lives. It changes nothing. Its Readback carries the same answer.
type KeyStorageReader interface {
	Connector
	ReadKeyStorage(ctx context.Context, sb Sandbox, target string) (KeyReading, error)
}

// keyStorageFamilies are the families whose vendor documents a way to tell. The
// list is checked against the code in both directions.
var keyStorageFamilies = []string{"a10", "azure-keyvault", "f5", "fortigate", "netscaler", "paloalto"}

// KeyStorageFamily reports whether a family reads where the key in use lives.
func KeyStorageFamily(name string) bool {
	for _, n := range keyStorageFamilies {
		if n == strings.TrimSpace(name) {
			return true
		}
	}
	return false
}

// KeyStorageFamilies reports the census, sorted.
func KeyStorageFamilies() []string {
	out := append([]string(nil), keyStorageFamilies...)
	sort.Strings(out)
	return out
}

// KeyRefusalPhrase opens the report of a relay that was stopped by where the
// key in use lives.
const KeyRefusalPhrase = "the key in use may not be replaced by a software key"

const keyRefusalMarker = "\nKey storage:\n"

// KeyRefusalDetail is what a relay reports for that refusal: the phrase and the
// reading, which holds no text of the device beyond object names.
func KeyRefusalDetail(reading KeyReading) string {
	body, err := json.Marshal(reading)
	if err != nil {
		return KeyRefusalPhrase
	}
	return KeyRefusalPhrase + keyRefusalMarker + string(body)
}

// ParseKeyRefusalDetail reads that report. ok is false for anything else,
// including a reading that stops nothing or holds more than the closed words
// and object names.
func ParseKeyRefusalDetail(detail string) (KeyReading, bool) {
	rest, found := strings.CutPrefix(detail, KeyRefusalPhrase+keyRefusalMarker)
	if !found || len(rest) > 2048 {
		return KeyReading{}, false
	}
	var reading KeyReading
	decoder := json.NewDecoder(strings.NewReader(rest))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&reading) != nil || !reading.Valid() ||
		(reading.Storage != KeyHardware && reading.Storage != KeyUnknown) {
		return KeyReading{}, false
	}
	return reading, true
}
