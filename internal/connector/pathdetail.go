// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
)

// deniedPathError names the file the operating system refused. Operations
// through an approved root report paths relative to it, or none at all.
type deniedPathError struct {
	path string
	err  error
}

func (e *deniedPathError) Error() string {
	return fmt.Sprintf("connector: the agent account %s is not permitted to change %q: %v", agentAccount(), e.path, e.err)
}

func (e *deniedPathError) Unwrap() error { return e.err }

// atPath adds path to a permission error; other errors are returned unchanged.
func atPath(path string, err error) error {
	var named *deniedPathError
	if err == nil || !errors.Is(err, os.ErrPermission) || errors.As(err, &named) {
		return err
	}
	return &deniedPathError{path: path, err: err}
}

func agentAccount() string {
	if current, err := user.Current(); err == nil && current.Username != "" {
		return strconv.Quote(current.Username)
	}
	return "uid " + strconv.Itoa(os.Geteuid())
}

// LocalPathDetail is the sentence that names the path a host deploy was refused
// and why: the profile's rule, or the operating system and the agent's account.
// It returns "" for any other failure.
func LocalPathDetail(err error) string {
	var refused refusedPathError
	if errors.As(err, &refused) {
		return refused.msg
	}
	var denied *deniedPathError
	if errors.As(err, &denied) {
		return denied.Error()
	}
	return ""
}
