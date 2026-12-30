// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/store"
)

func TestClassifyStaticValueForm(t *testing.T) {
	cases := map[string]string{
		"s3cret-passw0rd":                                   valueFormBare,
		"user:left@right@tcp(db:3306)/app":                  valueFormMySQL,
		"user:p@tcp()/app":                                  valueFormMySQL,
		"user:p@tcp6([::1]:3306)/app":                       valueFormMySQL,
		"user:p@unix(/tmp/mysql@local.sock)/app":            valueFormBare,
		"user:left@right@unix(/tmp/mysql.sock)/app":         valueFormMySQL,
		"user:a@tcp(x)/b?@! :%/#\tπ\n@@tcp([::1]:3306)/app": valueFormMySQL,
		"plain@value:with/slash":                            valueFormBare,
		"user:fragment@tcp(db:3306)":                        valueFormBare,
		"user:fragment@tcp(not closed/app":                  valueFormBare,

		"postgres://u:p@db:5432/app?sslmode=require": valueFormURL,
		"user:pass@tcp(db:3306)/app":                 valueFormMySQL,
		"host=db user=u password=p dbname=app":       valueFormKeywords,
		`{"access_key_id":"A"}`:                      valueFormJSON,
		"  postgresql://u:p@h/d\n":                   valueFormURL,
	}
	for in, want := range cases {
		if got := classifyStaticValueForm([]byte(in)); got != want {
			t.Errorf("classify(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestStaticRotationClassOfNamesWhereTheAttemptStopped(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{fmt.Errorf("stage: %w", &pgconn.PgError{Code: "28P01"}), store.StaticRotationClassRefusedSignIn},
		{fmt.Errorf("stage: %w", &pgconn.PgError{Code: "28000"}), store.StaticRotationClassRefusedSignIn},
		{fmt.Errorf("stage: %w", &pgconn.PgError{Code: "42501"}), store.StaticRotationClassRefusedChange},
		{fmt.Errorf("stage: %w", &net.OpError{Op: "dial", Err: errors.New("refused")}), store.StaticRotationClassUnreachable},
		{context.Canceled, ""},
		{errors.New("other"), ""},
	}
	for _, c := range cases {
		if got := staticRotationClassOf(c.err); got != c.want {
			t.Errorf("class of %v = %q, want %q", c.err, got, c.want)
		}
	}
	wrapped := withStaticRotationCause(&pgconn.PgError{Code: "28P01", Message: "password authentication failed for user x"})
	var tagged interface{ SafeDeliveryClass() string }
	if !errors.As(wrapped, &tagged) || tagged.SafeDeliveryClass() != store.StaticRotationClassRefusedSignIn {
		t.Fatalf("the error carries no closed class: %v", wrapped)
	}
}
