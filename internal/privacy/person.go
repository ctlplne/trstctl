// SPDX-License-Identifier: BUSL-1.1

package privacy

import (
	"sort"
	"strings"
)

// A person is one data subject with several names. The records that hold them say which names
// belong together, so that one export and one erasure cover all of them.

// Kinds of a person's name.
const (
	NameAccount         = "account"
	NameMail            = "email"
	NameDisplay         = "display_name"
	NameProviderSubject = "identity_provider_subject"
)

// PersonRecord is one record that names somebody: the names it holds together, by kind.
type PersonRecord struct {
	// Source says where the record is, in words a reviewer knows.
	Source string
	// Holder tells two people apart: the account the record belongs to, or, for a record of
	// somebody who has no account, its own identifier.
	Holder string
	Names  map[string][]string
}

// PersonName is one name of the person and the records that hold it.
type PersonName struct {
	Value   string   `json:"value"`
	Kind    string   `json:"kind"`
	FoundIn []string `json:"found_in"`
}

// SharedName is a name of the person that somebody else has too. It is left alone.
type SharedName struct {
	Value  string   `json:"value"`
	Kind   string   `json:"kind"`
	HeldBy []string `json:"held_by"`
}

// Person is everything the records call one person.
type Person struct {
	Names  []PersonName `json:"names"`
	Shared []SharedName `json:"shared"`
}

func nameKey(value string) string { return strings.ToLower(strings.TrimSpace(value)) }

// searchableName reports whether a name can be replaced wherever it stands without taking other
// words with it. A display name of one word ("Sam", "Admin") cannot.
func searchableName(kind, value string) bool {
	return ValidSubjectSelector(value) && !IsPlaceholder(value) &&
		(kind != NameDisplay || strings.ContainsRune(value, ' '))
}

// ResolvePerson finds every name of the person who is called given. It follows the records that
// hold given to their other names, and those to further records. A mail address or display name
// that two holders have says nothing about who is meant: it is named and not followed. The given
// name is always part of the answer, because the caller named it.
func ResolvePerson(given string, records []PersonRecord) Person {
	holders := map[string]map[string]bool{}
	for _, record := range records {
		for _, values := range record.Names {
			for _, value := range values {
				key := nameKey(value)
				if key == "" {
					continue
				}
				if holders[key] == nil {
					holders[key] = map[string]bool{}
				}
				holders[key][record.Holder] = true
			}
		}
	}
	shared := func(key string) bool { return len(holders[key]) > 1 }

	type found struct {
		kind, value string
		sources     map[string]bool
	}
	names := map[string]*found{nameKey(given): {kind: NameAccount, value: given, sources: map[string]bool{}}}
	if strings.Contains(given, "@") {
		names[nameKey(given)].kind = NameMail
	}
	others := map[string]*found{}
	taken := make([]bool, len(records))
	for grew := true; grew; {
		grew = false
		for i, record := range records {
			if taken[i] || !recordNames(record, names, shared) {
				continue
			}
			taken[i], grew = true, true
			for kind, values := range record.Names {
				for _, value := range values {
					key := nameKey(value)
					target := names
					if key != nameKey(given) && shared(key) {
						target = others
					} else if key != nameKey(given) && !searchableName(kind, value) {
						continue
					}
					entry := target[key]
					if entry == nil {
						entry = &found{kind: kind, value: strings.TrimSpace(value), sources: map[string]bool{}}
						target[key] = entry
					}
					entry.sources[record.Source] = true
				}
			}
		}
	}

	out := Person{Names: []PersonName{}, Shared: []SharedName{}}
	for _, entry := range names {
		out.Names = append(out.Names, PersonName{Value: entry.value, Kind: entry.kind, FoundIn: sortedKeys(entry.sources)})
	}
	sort.Slice(out.Names, func(i, j int) bool {
		// The name the caller gave leads.
		a, b := out.Names[i].Value, out.Names[j].Value
		if (a == given) != (b == given) {
			return a == given
		}
		return a < b
	})
	for key, entry := range others {
		out.Shared = append(out.Shared, SharedName{Value: entry.value, Kind: entry.kind, HeldBy: sortedKeys(holders[key])})
	}
	sort.Slice(out.Shared, func(i, j int) bool { return out.Shared[i].Value < out.Shared[j].Value })
	return out
}

// recordNames reports whether record holds one of the person's names that is theirs alone.
func recordNames[T any](record PersonRecord, names map[string]T, shared func(string) bool) bool {
	for _, values := range record.Names {
		for _, value := range values {
			key := nameKey(value)
			if _, ok := names[key]; ok && !shared(key) {
				return true
			}
		}
	}
	return false
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}
