// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// C0473: a transient storage failure must not be answered with the status the
// gateway treats as "stop recording for good".
func TestC0473RecordingUploadStatusSeparatesTransientFromRefusal(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want codes.Code
	}{
		{"database error", errors.New("connection reset"), codes.Unavailable},
		{"seal failure", fmt.Errorf("seal: %w", errors.New("kek unavailable")), codes.Unavailable},
		{"place kept moving", errors.New("server: the session's recording place kept moving; retry"), codes.Unavailable},
		{"other content", recordingRefusal{errors.New("chunk 1 of attempt 1 was already accepted with other content")}, codes.FailedPrecondition},
		{"wrapped refusal", fmt.Errorf("x: %w", recordingRefusal{errors.New("out of order")}), codes.FailedPrecondition},
	} {
		if got := status.Code(recordingUploadStatus(tc.err)); got != tc.want {
			t.Errorf("%s: code %v, want %v", tc.name, got, tc.want)
		}
	}
}
