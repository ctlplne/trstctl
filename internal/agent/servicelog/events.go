// SPDX-License-Identifier: BUSL-1.1

package servicelog

import "strings"

// Source is the name of the agent's events in the Windows Application log.
const Source = "trstctl-agent"

// Level is how the event log marks an event.
type Level int

// The levels.
const (
	Info Level = iota
	Warning
	Error
)

// The event numbers. The message file of the source takes 1 to 1000.
const (
	IDStarted           uint32 = 100
	IDStopped           uint32 = 101
	IDFailed            uint32 = 102
	IDUpgradeBegun      uint32 = 200
	IDUpgraded          uint32 = 201
	IDRolledBack        uint32 = 202
	IDUpgradeRefused    uint32 = 203
	IDUpgradeSuperseded uint32 = 204
	IDUpgradeFailed     uint32 = 205
)

// Event is one entry of the Windows event log.
type Event struct {
	ID    uint32
	Level Level
	Text  string
}

// Every local account may read the Application log, so a reason is scrubbed
// and cut short.
func reasonText(reason string) string {
	reason = strings.TrimPrefix(Scrub(strings.Join(strings.Fields(reason), " ")), Source+": ")
	if len(reason) > 1000 {
		reason = strings.ToValidUTF8(reason[:1000], "")
	}
	if reason == "" {
		return "no reason was given"
	}
	return reason
}

// Started says which release started, for which control plane, and where the
// log is.
func Started(version, controlPlane, logPath string) Event {
	text := "trstctl agent " + version + " started. Control plane: " + controlPlane + "."
	if logPath != "" {
		text += " Log: " + logPath
	} else {
		text += " No log file could be opened."
	}
	return Event{ID: IDStarted, Level: Info, Text: text}
}

// Stopped says that the service stopped when asked to.
func Stopped() Event { return Event{ID: IDStopped, Level: Info, Text: "trstctl agent stopped."} }

// Failed says that the agent ended with an error, and why.
func Failed(reason, logPath string) Event {
	text := "trstctl agent ended with an error: " + reasonText(reason)
	if logPath != "" {
		text += " (log: " + logPath + ")"
	}
	return Event{ID: IDFailed, Level: Error, Text: text}
}

// Upgrade is what the upgrade guard did: status is "begun", "upgraded",
// "rolled_back", "refused", "superseded" or "failed".
func Upgrade(status, from, to, reason string) Event {
	switch status {
	case "begun":
		return Event{ID: IDUpgradeBegun, Level: Info, Text: "Upgrade from " + from + " to " + to + " begun."}
	case "upgraded":
		return Event{ID: IDUpgraded, Level: Info, Text: "Upgraded to " + to + "."}
	case "rolled_back":
		return Event{ID: IDRolledBack, Level: Warning,
			Text: "Upgrade to " + to + " rolled back to " + from + ": " + reasonText(reason)}
	case "refused":
		return Event{ID: IDUpgradeRefused, Level: Warning, Text: "Upgrade to " + to + " refused: " + reasonText(reason)}
	case "superseded":
		return Event{ID: IDUpgradeSuperseded, Level: Info, Text: "Upgrade to " + to + " left alone: " + reasonText(reason)}
	default:
		return Event{ID: IDUpgradeFailed, Level: Error, Text: "The upgrade guard failed: " + reasonText(reason)}
	}
}
