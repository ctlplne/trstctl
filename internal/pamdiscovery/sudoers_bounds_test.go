// SPDX-License-Identifier: BUSL-1.1

package pamdiscovery

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestHostAccountsBoundsAliasResolution(t *testing.T) {
	lines := []string{
		"User_Alias A0 = A1,A1,A1,A1,A1,A1,A1,A1",
		"User_Alias A1 = A2,A2,A2,A2,A2,A2,A2,A2",
		"User_Alias A2 = A3,A3,A3,A3,A3,A3,A3,A3",
		"User_Alias A3 = operator",
		"A0 ALL=(ALL) ALL",
	}
	accounts, err := HostAccounts(context.Background(), HostInventory{
		Passwd:  []string{"operator:x:1000:1000::/home/operator:/bin/sh"},
		Sudoers: []SudoersFile{{Readable: true, Lines: lines}},
	})
	if err != nil || len(accounts) != 1 || len(accounts[0].Privileges) != 1 || accounts[0].Privileges[0] != "sudo:ALL" {
		t.Fatalf("resolved accounts=%+v err=%v", accounts, err)
	}
}

func TestHostAccountsReportsAliasBounds(t *testing.T) {
	var manyAliases []string
	for i := 0; i <= maxAliases; i++ {
		manyAliases = append(manyAliases, fmt.Sprintf("User_Alias STAFF%d = operator", i))
	}
	var manySubjects []string
	for i := 0; i <= MaxAccounts; i++ {
		manySubjects = append(manySubjects, fmt.Sprintf("user%d", i))
	}
	for name, lines := range map[string][]string{
		"member count":  {"User_Alias STAFF = " + strings.Repeat("operator,", maxAliasMembers+1), "STAFF ALL=(ALL) ALL"},
		"logical line":  {"User_Alias STAFF = " + strings.Repeat("operator\\", maxSudoersLogicalLineBytes), "operator ALL=(ALL) ALL"},
		"cycle":         {"User_Alias STAFF = STAFF", "STAFF ALL=(ALL) ALL"},
		"alias count":   manyAliases,
		"subject count": {strings.Join(manySubjects, ",") + " ALL=(ALL) ALL"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := HostAccounts(context.Background(), HostInventory{Sudoers: []SudoersFile{{Readable: true, Lines: lines}}})
			if !errors.Is(err, ErrSudoersBounds) {
				t.Fatalf("sudoers bound error=%v", err)
			}
		})
	}
}

func TestHostAccountsHonorsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := HostAccounts(ctx, HostInventory{Sudoers: []SudoersFile{{Readable: true, Lines: []string{"operator ALL=(ALL) ALL"}}}})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled host scan=%v", err)
	}
}

func FuzzSudoersAliasBounds(f *testing.F) {
	for _, seed := range []string{
		"User_Alias STAFF = operator\nSTAFF ALL=(ALL) ALL\n",
		"User_Alias STAFF = %ops,operator\nSTAFF ALL=(ALL) /bin/id\n",
		"User_Alias STAFF = NEXT\nUser_Alias NEXT = operator\nSTAFF ALL=(ALL) ALL\n",
		"User_Alias STAFF = STAFF\nSTAFF ALL=(ALL) ALL\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > maxSudoersLogicalLineBytes {
			t.Skip()
		}
		_, _ = HostAccounts(context.Background(), HostInventory{Sudoers: []SudoersFile{{
			Readable: true, Lines: strings.Split(string(raw), "\n"),
		}}})
	})
}
