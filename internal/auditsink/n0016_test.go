// SPDX-License-Identifier: BUSL-1.1

package auditsink

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestN0016SyslogBatchRejectsOversizeMessage(t *testing.T) {
	big := collectorRecord{}
	big.Data = []byte(`"` + strings.Repeat("a", maxSyslogMessage) + `"`)
	var buf bytes.Buffer
	err := writeSyslogBatch(&buf, []collectorRecord{big}, []time.Time{time.Unix(1, 0)})
	if !errors.Is(err, ErrSyslogMessageTooLarge) {
		t.Fatalf("err = %v, want ErrSyslogMessageTooLarge", err)
	}
	if buf.Len() != 0 {
		t.Fatal("an oversize message was written")
	}
}
