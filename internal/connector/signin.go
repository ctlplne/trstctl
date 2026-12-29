// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// An action that signs in to a management interface on the host, such as
// Tomcat's Manager or a database, is retried with every new attempt of its job.
// A wrong password tried every half minute locks the account. After a refusal
// the action is therefore held for longer each time, until the credential in
// one of the files it names has changed.

// ErrSignInRefused marks a failed action whose answer was that the password or
// token was refused, and an attempt that is held for that reason.
var ErrSignInRefused = errors.New("connector: the management interface refused the password; trying again too often can lock the account")

var signInRefusals = regexp.MustCompile(`(?i)\bHTTP(/[0-9.]+)? 40[13]\b|\b401 Unauthorized\b|\b403 Forbidden\b|returned error: 40[13]\b|Access denied for user|\bERROR 1045\b`)

var signInDelays = []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour}

type signInHold struct {
	refusals int
	until    time.Time
	// stamp is the state of the files the action names when it was refused.
	stamp string
}

var (
	signInMu    sync.Mutex
	signInHolds = map[string]signInHold{}
	signInNow   = time.Now
)

func signInKey(a LocalAction) string {
	return a.Command + "\x00" + strings.Join(a.Args, "\x00") + "\x00" + strings.Join(withActionEnv(nil, a.Env), "\x00")
}

// credentialStamp describes every file the action names in an argument or a
// variable, the program apart: a changed password file changes it.
func credentialStamp(a LocalAction) string {
	values := append(append([]string(nil), a.Args...), withActionEnv(nil, a.Env)...)
	var out strings.Builder
	for _, value := range values {
		if _, after, found := strings.Cut(value, "="); found {
			value = after
		}
		if !filepath.IsAbs(value) {
			continue
		}
		if info, err := os.Stat(value); err == nil && info.Mode().IsRegular() {
			fmt.Fprintf(&out, "%s %d %d %o;", value, info.Size(), info.ModTime().UnixNano(), info.Mode().Perm())
		}
	}
	return out.String()
}

// held answers for an action that must not be tried yet.
func heldSignIn(a LocalAction) error {
	signInMu.Lock()
	defer signInMu.Unlock()
	hold, ok := signInHolds[signInKey(a)]
	if !ok || hold.stamp != credentialStamp(a) || !signInNow().Before(hold.until) {
		return nil
	}
	return &activationFailure{cause: errors.New("connector: not tried again yet"), signIn: true,
		output: fmt.Sprintf("The action %s was refused its password %d time(s). Trying again too often can lock the account, so it is not run again before %s. A changed password file is tried at once.",
			a.LogicalName, hold.refusals, hold.until.UTC().Format("15:04 UTC"))}
}

// recordSignIn keeps the count of refusals in a row; a success ends it.
func recordSignIn(a LocalAction, refused bool) {
	signInMu.Lock()
	defer signInMu.Unlock()
	key := signInKey(a)
	if !refused {
		delete(signInHolds, key)
		return
	}
	hold, stamp := signInHolds[key], credentialStamp(a)
	if hold.stamp != stamp {
		hold = signInHold{stamp: stamp}
	}
	hold.refusals++
	hold.until = signInNow().Add(signInDelays[min(hold.refusals, len(signInDelays))-1])
	signInHolds[key] = hold
}

// SignInHeld says whether one of the named actions is held after a refused
// password, so that a deploy stops before it writes anything.
func SignInHeld(cfg LocalOpsConfig, names []string) error {
	for _, name := range names {
		for _, action := range cfg.Actions {
			action.Command = filepath.Clean(strings.TrimSpace(action.Command))
			if strings.TrimSpace(action.LogicalName) != name {
				continue
			}
			if err := heldSignIn(action); err != nil {
				return err
			}
		}
	}
	return nil
}
