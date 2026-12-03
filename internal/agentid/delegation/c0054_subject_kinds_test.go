// SPDX-License-Identifier: BUSL-1.1

package delegation

import (
	"reflect"
	"testing"

	"trstctl.com/trstctl/internal/eventspec"
)

// TestC0054RevokeSubjectMatchesCredentialRecordAndAgent proves the descendant set resolves
// a subject that is a credential id, a delegation record digest not only a delegator/delegate party id; an unknown subject
// still matches nothing.
func TestC0054RevokeSubjectMatchesCredentialRecordAndAgent(t *testing.T) {
	rootDig, leafDig, cred := dig("root"), dig("leaf"), dig("cred")
	seq := []eventspec.Event{
		mustEncodeSeq(t, DelegationRecordedV1{RecordDigest: rootDig, RootAnchor: true, DelegatorID: "alice", DelegateID: "bob"}, 1),
		mustEncodeSeq(t, DelegationRecordedV1{RecordDigest: leafDig, ParentDigest: rootDig, DelegatorID: "bob", DelegateID: "carol"}, 2),
		mustEncodeSeq(t, IssuanceRecordedV1{CredentialDigest: cred, SubjectID: "agent-7", ChainDigest: leafDig}, 3),
	}
	want := []string{hexKey(cred)}
	for name, subject := range map[string]string{
		"party":         "bob",
		"credential id": hexKey(cred),
		"leaf record":   hexKey(leafDig),
		"root record":   hexKey(rootDig),
	} {
		got, err := DescendantSetOf(seq, subject, UnboundedWatermark)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got.Credentials, want) {
			t.Errorf("%s %q: credentials = %v, want %v", name, subject, got.Credentials, want)
		}
	}
	for _, none := range []string{"mallory", "", "deadbeef"} {
		got, err := DescendantSetOf(seq, none, UnboundedWatermark)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Credentials) != 0 {
			t.Errorf("unknown subject %q matched %v", none, got.Credentials)
		}
	}
}
