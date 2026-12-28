// SPDX-License-Identifier: BUSL-1.1

package inputtext

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

// BenchmarkOneSpelling measures the check on a body of a megabyte, beside the decoding of
// the same body into a map.
func BenchmarkOneSpelling(b *testing.B) {
	var out strings.Builder
	out.WriteString(`{"items":[`)
	for i := 0; out.Len() < 1<<20; i++ {
		if i > 0 {
			out.WriteByte(',')
		}
		out.WriteString(`{"id":"` + strconv.Itoa(i) + `","name":"host-` + strconv.Itoa(i) + `.example.test","enabled":true,"tags":["a","b"]}`)
	}
	out.WriteString(`]}`)
	body := []byte(out.String())
	b.Run("check", func(b *testing.B) {
		b.SetBytes(int64(len(body)))
		b.ReportAllocs()
		for b.Loop() {
			if err := OneSpelling(body); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("decode", func(b *testing.B) {
		b.SetBytes(int64(len(body)))
		b.ReportAllocs()
		for b.Loop() {
			var v any
			if err := json.Unmarshal(body, &v); err != nil {
				b.Fatal(err)
			}
		}
	})
}
