// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"errors"
	"slices"
	"testing"
)

func TestSlowestRequestsStayInTheirOrder(t *testing.T) {
	var all []SlowRequest
	for i := range 12 {
		all = append(all, SlowRequest{AfterMS: float64(i * 15), TookMS: 15})
	}
	for _, i := range []int{3, 7, 8, 9, 10} {
		all[i].TookMS = float64(200 + i)
	}
	got := slowestRequests(all)
	want := []SlowRequest{{45, 203}, {105, 207}, {120, 208}, {135, 209}, {150, 210}}
	if !slices.Equal(got, want) {
		t.Fatalf("slowest = %v, want %v", got, want)
	}
	if got := slowestRequests(all[:2]); len(got) != 2 {
		t.Fatalf("two requests give %d", len(got))
	}
}

func TestDatabaseLogCountsTheFilesThatAWindowBegan(t *testing.T) {
	const file = 16 << 20
	from := databaseLogPosition{written: 3*file - 100, fileSize: file, checkpoints: 1}
	got := from.to(databaseLogPosition{written: 5*file + 7, fileSize: file, checkpoints: 2})
	if *got != (DatabaseLogUse{Bytes: 2*file + 107, FilesBegun: 3, Checkpoints: 1}) {
		t.Fatalf("use = %+v", *got)
	}
	if got := from.to(databaseLogPosition{err: errors.New("no connection")}); got.Error == "" {
		t.Fatal("an unread position must say so")
	}
}
