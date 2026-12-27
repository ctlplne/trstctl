// SPDX-License-Identifier: BUSL-1.1

package tenantnames

import (
	"context"
	"errors"
	"testing"
)

type fakeRecorded struct {
	held, withdrawn []string
	anywhere        bool
	err             error
}

func (f fakeRecorded) DNSNames(context.Context, string) ([]string, []string, error) {
	return f.held, f.withdrawn, f.err
}

func (f fakeRecorded) AnyDNSName(context.Context) (bool, error) { return f.anywhere, f.err }

func TestBookCountsTheFileAndTheRecordedNames(t *testing.T) {
	file := Grants{"a": {"file.example"}, "b": {"birch.shared.example"}}
	names, err := Book{File: file, Records: fakeRecorded{held: []string{"recorded.example", "shared.example"}, withdrawn: []string{"old.example"}}}.For(context.Background(), "a")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"www.file.example": true, "recorded.example": true, "*.recorded.example": true,
		"web.shared.example": true,
		// The file gives this one to another tenant, so no recorded name reaches it.
		"web.birch.shared.example": false, "*.shared.example": false,
		"old.example": false, "other.example": false, "notrecorded.example": false,
	} {
		if got := names.Allows(name); got != want {
			t.Errorf("Allows(%q) = %t, want %t", name, got, want)
		}
	}
	if names.TakenAway("www.old.example") != "old.example" || !names.Shared || !names.Assigned() {
		t.Errorf("names = %+v", names)
	}
}

func TestBookRefusesWhenTheRecordedNamesCannotBeRead(t *testing.T) {
	broken := errors.New("database gone")
	if _, err := (Book{File: Grants{"a": {"file.example"}}, Records: fakeRecorded{err: broken}}).For(context.Background(), "a"); !errors.Is(err, broken) {
		t.Fatalf("err = %v, want the read error: a replica must not guess", err)
	}
}
