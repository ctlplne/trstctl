// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// ASN.1 string tags that can carry a DirectoryString or similar attribute value.
const (
	tagUTF8String      = 12
	tagNumericString   = 18
	tagPrintableString = 19
	tagTeletexString   = 20
	tagIA5String       = 22
	tagUniversalString = 28
	tagBMPString       = 30
)

type nameAttribute struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

type nameRDN []nameAttribute

// distinguishedNamesEqual compares two DER-encoded Names by value: the same
// attribute types in the same order, with the same characters in each. The type
// of a string (PrintableString, UTF8String and the others) does not matter:
// another tool may write the same name with another one, and a byte comparison
// would refuse a renewal that carries exactly the identity of the certificate.
// Letter case and spaces do matter. RFC 5280 would ignore them, but a renewal
// must not hand out a name that some reader takes for another one.
func distinguishedNamesEqual(a, b []byte) bool {
	if bytes.Equal(a, b) {
		return true
	}
	left, ok := parseNameRDNs(a)
	if !ok {
		return false
	}
	right, ok := parseNameRDNs(b)
	if !ok || len(left) != len(right) {
		return false
	}
	for i := range left {
		if !equalStrings(left[i], right[i]) {
			return false
		}
	}
	return true
}

func parseNameRDNs(der []byte) ([]nameRDN, bool) {
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &seq); err != nil || len(rest) != 0 || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, false
	}
	var out []nameRDN
	body := seq.Bytes
	for len(body) > 0 {
		var set asn1.RawValue
		rest, err := asn1.Unmarshal(body, &set)
		if err != nil || set.Tag != asn1.TagSet || !set.IsCompound {
			return nil, false
		}
		body = rest
		var rdn nameRDN
		items := set.Bytes
		for len(items) > 0 {
			var attr nameAttribute
			next, err := asn1.Unmarshal(items, &attr)
			if err != nil {
				return nil, false
			}
			items = next
			rdn = append(rdn, attr)
		}
		out = append(out, rdn)
	}
	return out, true
}

// equalStrings compares the attributes of two RDNs as sets: a multi-valued
// RDN has no order.
func equalStrings(a, b nameRDN) bool {
	if len(a) != len(b) {
		return false
	}
	left, right := attributeKeys(a), attributeKeys(b)
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func attributeKeys(rdn nameRDN) []string {
	keys := make([]string, len(rdn))
	for i, attr := range rdn {
		keys[i] = attr.Type.String() + "=" + attributeValueKey(attr.Value)
	}
	sort.Strings(keys)
	return keys
}

// attributeValueKey reduces a string value to a form that equal names share.
// A value that is not a string stays as its exact encoding.
func attributeValueKey(v asn1.RawValue) string {
	text, ok := decodeNameString(v)
	if !ok {
		return "der:" + string(v.FullBytes)
	}
	return "str:" + text
}

func decodeNameString(v asn1.RawValue) (string, bool) {
	if v.Class != asn1.ClassUniversal || v.IsCompound {
		return "", false
	}
	switch v.Tag {
	case tagUTF8String:
		return string(v.Bytes), utf8.Valid(v.Bytes)
	case tagPrintableString, tagIA5String, tagNumericString:
		return string(v.Bytes), true
	case tagTeletexString:
		runes := make([]rune, len(v.Bytes))
		for i, c := range v.Bytes {
			runes[i] = rune(c)
		}
		return string(runes), true
	case tagBMPString:
		if len(v.Bytes)%2 != 0 {
			return "", false
		}
		units := make([]uint16, len(v.Bytes)/2)
		for i := range units {
			units[i] = uint16(v.Bytes[2*i])<<8 | uint16(v.Bytes[2*i+1])
		}
		return string(utf16.Decode(units)), true
	case tagUniversalString:
		if len(v.Bytes)%4 != 0 {
			return "", false
		}
		runes := make([]rune, len(v.Bytes)/4)
		for i := range runes {
			runes[i] = rune(uint32(v.Bytes[4*i])<<24 | uint32(v.Bytes[4*i+1])<<16 | uint32(v.Bytes[4*i+2])<<8 | uint32(v.Bytes[4*i+3]))
		}
		return string(runes), true
	}
	return "", false
}

// describeSubject renders a DER Name for an operator message. It returns
// "(unreadable)" for bytes that are not a Name.
func describeSubject(der []byte) string {
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(der, &rdns); err != nil || len(rest) != 0 {
		return "(unreadable)"
	}
	if len(rdns) == 0 {
		return "(empty)"
	}
	text := rdns.String()
	if len(text) > 512 {
		text = text[:512] + "..."
	}
	return text
}

const maxDescribedNames = 8

// describeSANs lists the alternative names of one side for an operator message.
func describeSANs(names map[string]int) string {
	if len(names) == 0 {
		return "none"
	}
	labels := make([]string, 0, len(names))
	for key := range names {
		labels = append(labels, sanLabel(key))
	}
	sort.Strings(labels)
	if len(labels) > maxDescribedNames {
		more := len(labels) - maxDescribedNames
		labels = append(labels[:maxDescribedNames], "and "+strconv.Itoa(more)+" more")
	}
	return strings.Join(labels, ", ")
}

// sanLabel names one GeneralName key from enrollmentSANs: a lowercase DNS name
// as "dns:name", any other alternative by its type and text.
func sanLabel(key string) string {
	if strings.HasPrefix(key, "dns:") {
		return key
	}
	var v asn1.RawValue
	if _, err := asn1.Unmarshal([]byte(key), &v); err != nil {
		return "unreadable name"
	}
	switch v.Tag {
	case 1:
		return "email:" + string(v.Bytes)
	case 6:
		return "uri:" + string(v.Bytes)
	case 7:
		return "ip:" + net.IP(v.Bytes).String()
	}
	return "name of type " + strconv.Itoa(v.Tag)
}
