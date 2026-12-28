// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/oneline"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

const (
	noticeReasonRunes = 200
	noticeFieldRunes  = 120
	// noticeErasureKind is the resource kind of a request to erase a person.
	noticeErasureKind = "privacy_subject"
)

// approvalNoticeDetail says who asks for what, so a reviewer can decide from
// the notice whether to open it now. It reads only the readable facts of the
// request: names, the requester's own reason and the deadline. It never
// reads a credential, a ticket or a digest. Every value that a person typed
// is put on a line of its own, bounded and free of control characters.
func approvalNoticeDetail(request projections.ApprovalRequested) string {
	who := noticeText(request.Requester, noticeFieldRunes)
	headline, lines := approvalNoticeFacts(request)
	// A mail stays where it is read and cannot be erased, so one about an erasure carries
	// neither the person's names nor the reason, which may name them.
	if request.ResourceKind != noticeErasureKind {
		lines = append(lines, noticeLine("Reason", request.Reason, noticeReasonRunes))
	}
	if seconds := noticeEvidenceSeconds(request.EvidenceRefs); seconds > 0 {
		lines = append(lines, "Lasts: "+noticeDuration(seconds))
	}
	if !request.ExpiresAt.IsZero() {
		lines = append(lines, "Can be approved until: "+request.ExpiresAt.UTC().Format("2006-01-02 15:04 UTC"))
	}
	var b strings.Builder
	b.WriteString(who + " asks " + headline)
	for _, line := range lines {
		if line != "" {
			b.WriteString("\n" + line)
		}
	}
	return b.String()
}

func approvalNoticeFacts(request projections.ApprovalRequested) (string, []string) {
	name := request.ResourceName
	if name == "" {
		name = request.ResourceID
	}
	switch request.ResourceKind {
	case "pam":
		if kind, rest, ok := strings.Cut(name, "/"); ok {
			target, role := rest, ""
			if i := strings.LastIndex(rest, ":"); i >= 0 {
				target, role = rest[:i], rest[i+1:]
			}
			return "for a privileged session", []string{
				noticeLine("Target", kind+" "+target, noticeFieldRunes),
				noticeLine("Role", role, noticeFieldRunes),
				noticeLine("Account", noticeEvidence(request.EvidenceRefs, "pam-ssh-principal:"), noticeFieldRunes),
			}
		}
		return "for a privileged session", []string{noticeLine("Target", name, noticeFieldRunes)}
	case "pam_checkout":
		return "to check out a vaulted account", []string{
			noticeLine("Target", name, noticeFieldRunes),
			noticeLine("Account secret", noticeEvidence(request.EvidenceRefs, "pam-checkout-account:"), noticeFieldRunes),
		}
	case "identity":
		return "to " + noticeText(request.Action, 40) + " a certificate", []string{
			noticeLine("Certificate", name, noticeFieldRunes),
			noticeChange(request.FromState, request.ToState),
		}
	case "secret":
		return "to " + noticeText(request.Action, 40) + " a secret", []string{noticeLine("Secret", name, noticeFieldRunes)}
	case noticeErasureKind:
		return "to erase the records of a person", []string{"Open the request to see who, and why. This message names neither."}
	case store.MCPApprovalKind:
		return "for a change through an assistant", []string{noticeLine("Operation", name, noticeFieldRunes)}
	case "managed_key":
		action := strings.TrimPrefix(request.Action, "managedkey:")
		return "to " + noticeText(action, 40) + " a managed key", []string{noticeLine("Key", name, noticeFieldRunes)}
	default:
		return "to " + noticeText(request.Action, 40) + " " + noticeText(request.ResourceKind, 40), []string{noticeLine("Target", name, noticeFieldRunes)}
	}
}

func noticeLine(label, value string, limit int) string {
	if text := noticeText(value, limit); text != "" {
		return label + ": " + text
	}
	return ""
}

// noticeText makes one line out of text a person typed.
func noticeText(value string, limit int) string { return oneline.Text(value, limit) }

func noticeEvidence(refs []string, prefix string) string {
	for _, ref := range refs {
		if value, ok := strings.CutPrefix(ref, prefix); ok {
			return value
		}
	}
	return ""
}

func noticeEvidenceSeconds(refs []string) int {
	for _, prefix := range []string{"pam-ttl-seconds:", "pam-checkout-ttl:"} {
		if seconds, err := strconv.Atoi(noticeEvidence(refs, prefix)); err == nil && seconds > 0 {
			return seconds
		}
	}
	return 0
}

func noticeDuration(seconds int) string {
	d := time.Duration(seconds) * time.Second
	switch {
	case seconds%3600 == 0:
		return plural(int(d/time.Hour), "hour")
	case seconds%60 == 0:
		return plural(int(d/time.Minute), "minute")
	default:
		return plural(seconds, "second")
	}
}

func plural(n int, unit string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", unit)
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

func noticeChange(from, to string) string {
	if from == "" || to == "" {
		return ""
	}
	return noticeLine("Change", from+" to "+to, noticeFieldRunes)
}
