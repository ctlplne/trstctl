// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"context"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/store"
)

// A queued alert keeps people and things as the records know them, by ID. The names are
// put in as the message goes out, so no queued copy holds a name that an erasure would
// have to find, and a message written after an erasure carries none.

// NameLookup says what the people and things that a message mentions are called.
type NameLookup interface {
	SubjectNames(ctx context.Context, tenantID string, subjects []string) (map[string]string, error)
	ThingNames(ctx context.Context, tenantID string, ids []string) (map[string]store.ThingName, error)
}

// MayReadPeople reports whether the person with this sign-in subject may see the
// organization's people.
type MayReadPeople func(ctx context.Context, tenantID, subject string) (bool, error)

// AlertReference is an ID behind a name that a message shows, for a receiver that is a program.
type AlertReference struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// SetNames lets messages call people and things by name.
func (d *Dispatcher) SetNames(lookup NameLookup, mayReadPeople MayReadPeople) {
	d.names, d.mayReadPeople = lookup, mayReadPeople
}

// namesPeople are the channels that carry an organization's messages to its own people.
// Paging, ticket and collector services are outside it and get no person's name.
var namesPeople = map[string]bool{"email": true, "slack": true, "msteams": true, "webhook": true}

// wordings are one alert as its readers get it: with the names of people for the
// organization's own channels, and without them for every other receiver.
type wordings struct{ own, outside Alert }

func (w wordings) forChannel(channel string) Alert {
	if namesPeople[normalizeChannelName(channel)] {
		return w.own
	}
	return w.outside
}

// Worded is the alert as the channel's readers get it: names first, and the page to act on.
func (d *Dispatcher) Worded(ctx context.Context, channel string, a Alert) Alert {
	a.LinkBase = d.linkBase
	return d.wordings(ctx, a).forChannel(channel)
}

const (
	// maxMentions bounds the lookup of one message.
	maxMentions = 400
	minSubject  = 6
)

// mentions returns the IDs that the texts of a name: of records, and of sign-ins.
func mentions(a Alert) (things, subjects []string) {
	add := func(id string) {
		if len(things)+len(subjects) >= maxMentions {
			return
		}
		if parsed, err := uuid.Parse(id); err == nil && len(id) == 36 && !slices.Contains(things, parsed.String()) {
			things = append(things, parsed.String())
		}
		if looksLikeSignIn(id) && !slices.Contains(subjects, id) {
			subjects = append(subjects, id)
		}
	}
	for _, text := range []string{a.Subject, a.Detail} {
		eachMention(text, func(id string) string { add(id); return "" })
	}
	if a.IdentityID != "" {
		add(a.IdentityID)
	}
	return things, subjects
}

// looksLikeSignIn keeps ordinary words out of the lookup: an identity provider's subject
// has a digit or one of the marks of an address or a qualified name.
func looksLikeSignIn(word string) bool {
	return len(word) >= minSubject && (strings.ContainsAny(word, "@|:") || strings.IndexFunc(word, unicode.IsDigit) >= 0)
}

const wordMarks = `.,;:!?()[]{}<>"'`

// idPrefix is a word such as "member:" or "session/" in front of an ID.
var idPrefix = regexp.MustCompile(`^([a-z_-]+[:/])(.+)$`)

// eachMention calls replace for every word of text that can be an ID, and puts in what it
// returns. Links, console paths and the arguments of a command stay as they are.
func eachMention(text string, replace func(id string) string) string {
	lines := strings.Split(text, "\n")
	for n, line := range lines {
		command := ""
		if at := strings.Index(line, "trstctl-cli "); at >= 0 {
			line, command = line[:at], line[at:]
		}
		words := strings.Split(line, " ")
		for i, word := range words {
			core := strings.Trim(word, wordMarks)
			if core == "" || strings.HasPrefix(core, "/") || strings.Contains(core, "://") || strings.ContainsAny(core, "?=") {
				continue
			}
			id, prefix := core, ""
			with := replace(id)
			if parts := idPrefix.FindStringSubmatch(core); with == "" && parts != nil {
				prefix, id = parts[1], parts[2]
				with = replace(id)
			}
			if with == "" {
				continue
			}
			switch prefix {
			case "session/":
				prefix = "session "
			case "certificate:", "identity:":
				prefix = ""
			}
			words[i] = strings.Replace(word, core, prefix+with, 1)
		}
		lines[n] = strings.Join(words, " ") + command
	}
	return strings.Join(lines, "\n")
}

// wordings looks up, once for a delivery, what the alert mentions.
func (d *Dispatcher) wordings(ctx context.Context, a Alert) wordings {
	a = linked(a)
	out := wordings{own: a, outside: a}
	if d.names == nil {
		return out
	}
	thingIDs, subjects := mentions(a)
	things, err := d.names.ThingNames(ctx, a.TenantID, thingIDs)
	if err != nil {
		// The message matters more than its names.
		slog.Default().Warn("the names for a notification could not be read", "error", err)
		return out
	}
	called := map[string]string{}
	for id, thing := range things {
		name := thing.Name
		if thing.Certificate {
			name = CertificateName(thing.Name, thing.SANs)
		}
		if name = strings.TrimSpace(flattenText(name)); name != "" {
			called[id] = name
		}
		// A privileged session is named by the person it is for.
		for _, word := range strings.Fields(name) {
			if looksLikeSignIn(word) && !slices.Contains(subjects, word) {
				subjects = append(subjects, word)
			}
		}
	}
	out.outside = named(a, called, nil)
	out.own = out.outside
	if !d.recipientMayReadPeople(ctx, a) || len(subjects) == 0 {
		return out
	}
	people, err := d.names.SubjectNames(ctx, a.TenantID, subjects)
	if err != nil {
		slog.Default().Warn("the names for a notification could not be read", "error", err)
		return out
	}
	out.own = named(a, called, people)
	return out
}

// recipientMayReadPeople holds a message to one person to what that person may see. A
// message to a channel goes where an administrator of the organization sends it.
func (d *Dispatcher) recipientMayReadPeople(ctx context.Context, a Alert) bool {
	if a.Recipient == nil || d.mayReadPeople == nil {
		return true
	}
	may, err := d.mayReadPeople(ctx, a.TenantID, a.Recipient.Subject)
	return err == nil && may
}

// named puts the names into the texts of a. A thing's name can hold a sign-in subject,
// which people then names.
func named(a Alert, things, people map[string]string) Alert {
	var refs []AlertReference
	note := func(id, name string) {
		if !slices.ContainsFunc(refs, func(r AlertReference) bool { return r.ID == id }) {
			refs = append(refs, AlertReference{ID: id, Name: name})
		}
	}
	person := func(id string) string {
		if name := strings.TrimSpace(flattenText(people[id])); name != "" {
			note(id, name)
			return name
		}
		return ""
	}
	name := func(id string) string {
		if found := person(id); found != "" {
			return found
		}
		thing := things[strings.ToLower(id)]
		if thing == "" {
			return ""
		}
		thing = eachMention(thing, person)
		note(id, thing)
		return thing
	}
	a.Subject = eachMention(a.Subject, name)
	a.Detail = eachMention(a.Detail, name)
	a.IdentityName = things[strings.ToLower(a.IdentityID)]
	a.References = refs
	return a
}
