// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"bytes"
	"encoding/json"
	"testing"

	"trstctl.com/trstctl/internal/crypto/secret"
)

func TestCredentialJSONPreservesValidText(t *testing.T) {
	for _, test := range []struct {
		name string
		raw  []byte
		want []byte
	}{
		{"plain", []byte(`"fixture-only"`), []byte("fixture-only")},
		{"ASCII Unicode escape", []byte(`"fixture\u002donly"`), []byte("fixture-only")},
		{"space", []byte(`"fixture only"`), []byte("fixture only")},
		{"quote", []byte(`"fixture\"only"`), []byte("fixture\"only")},
		{"backslash", []byte(`"fixture\\only"`), []byte("fixture\\only")},
		{"colon", []byte(`"fixture:only"`), []byte("fixture:only")},
		{"UTF8 text", []byte(`"fixtur\u00e9 only"`), []byte("fixturé only")},
	} {
		t.Run(test.name, func(t *testing.T) {
			var value Credential
			defer func() { secret.Wipe(value) }()
			if err := json.Unmarshal(test.raw, &value); err != nil {
				t.Fatalf("valid credential JSON was rejected: %v", err)
			}
			if !bytes.Equal(value, test.want) {
				t.Fatal("credential bytes changed during JSON decoding")
			}
		})
	}
}

func TestCredentialJSONWipesReplacedOrRejectedValues(t *testing.T) {
	for _, test := range []struct {
		name    string
		raw     []byte
		wantErr bool
	}{
		{"valid replacement", []byte(`"new-fixture-only"`), false},
		{"escaped newline", []byte(`"fixture\nonly"`), true},
		{"escaped carriage return", []byte(`"fixture\ronly"`), true},
		{"escaped tab", []byte(`"fixture\tonly"`), true},
		{"DEL", []byte(`"fixture\u007fonly"`), true},
		{"C1 control", []byte(`"fixture\u0085only"`), true},
		{"lone surrogate", []byte(`"fixture\ud800only"`), true},
		{"invalid JSON escape", []byte(`"fixture\xonly"`), true},
		{"wrong type", []byte(`123`), true},
	} {
		t.Run(test.name, func(t *testing.T) {
			previous := []byte("replaced-fixture-only")
			value := Credential(previous)
			err := value.UnmarshalJSON(test.raw)
			if (err != nil) != test.wantErr {
				t.Fatalf("decode error presence=%t, want %t", err != nil, test.wantErr)
			}
			if !bytes.Equal(previous, make([]byte, len(previous))) {
				t.Error("previous owned credential buffer was not wiped")
			}
			if test.wantErr && len(value) != 0 {
				t.Error("a rejected credential retained an owned value")
			}
			secret.Wipe(value)
		})
	}
}
