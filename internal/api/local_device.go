// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/privacy"
)

// The device cookie is how a browser that has already signed in is told apart
// from a guesser on the network. After a successful local sign-in the server
// sets a long-lived cookie bound to the account and to one random device id. A
// sign-in that presents a valid cookie for the account is judged by that
// device's own backoff and is never refused because of other clients' failures;
// every sign-in without one shares the account's single cookieless budget (see
// store.BeginLocalVerification).
//
// The cookie holds no secret that signs anyone in: a random device id, a
// pseudonymous account tag, the credential epoch, an expiry and a keyed MAC over
// them. Presenting it only changes which counter judges the passphrase. The MAC
// key is derived from the deployment's session secret, so rotating that secret
// retires every device cookie at once. The epoch is the credential's own
// set-time, so a passphrase change or a reset retires the account's cookies too.

const (
	// localDeviceCookieTTL is how long a device cookie lasts (renewed at each
	// successful sign-in).
	localDeviceCookieTTL = 180 * 24 * time.Hour

	// LocalCookielessWindow and LocalCookielessLimit are the account's budget of
	// real verifications for sign-ins without a device cookie, across all
	// networks: at most LocalCookielessLimit in each window, so at most 240 real
	// guesses a day (24 windows of 10), against the 100 a day NIST SP 800-63B
	// section 5.2.2 sets as the ceiling for consecutive failures. The ten cover
	// the administrator's own typos on a new browser (two are free per device and
	// a third attempt succeeds); an attacker who spends them delays a new browser
	// until the window ends or the host runs `trstctl admin local-signin reset`,
	// and never delays a browser that holds a device cookie.
	LocalCookielessWindow = time.Hour
	LocalCookielessLimit  = 10

	// localAccountingTimeout bounds the bookkeeping that follows a verification.
	// It runs on a context detached from the request, so a client that
	// disconnects while the hash is being checked still has its failure counted.
	localAccountingTimeout = 10 * time.Second

	deviceCookieDomain    = "trstctl/local/device-cookie/v1\x00"
	deviceCookieKeyDomain = "trstctl/local/device-cookie-key/v1"
	deviceCookieVersion   = "v1"
	deviceCookieName      = "trstctl_device"
)

// DeriveLocalDeviceKey derives the device cookie's MAC key from the session
// secret, so it lives wherever the session secret lives and rotates with it.
func DeriveLocalDeviceKey(sessionSecret []byte) []byte {
	return crypto.HMACSHA256(sessionSecret, []byte(deviceCookieKeyDomain))
}

// deviceCookie is a parsed, MAC-verified device cookie. Epoch and the account
// tag are checked against the account once the user name is known.
type deviceCookie struct {
	ID      string
	Tag     string
	Epoch   int64
	Expires int64
}

func deviceAccountTag(accountKey string) string { return crypto.SHA256Hex([]byte(accountKey))[:32] }

func (a *API) deviceCookieName() string {
	if a.auth != nil && a.auth.Secure {
		return "__Host-" + deviceCookieName
	}
	return deviceCookieName
}

func (a *API) deviceMAC(id, tag string, epoch, exp int64) string {
	data := deviceCookieDomain + id + "\x00" + tag + "\x00" + strconv.FormatInt(epoch, 10) + "\x00" + strconv.FormatInt(exp, 10)
	return crypto.SHA256Base64URL(crypto.HMACSHA256(a.localSignIn.cfg.DeviceKey, []byte(data)))
}

// presentedDeviceCookie returns the request's device cookie when it is
// well formed, carries a valid MAC and has not expired; nil otherwise. It does
// not say the cookie fits any account.
func (a *API) presentedDeviceCookie(r *http.Request, now time.Time) *deviceCookie {
	l := a.localSignIn
	if l == nil || len(l.cfg.DeviceKey) == 0 {
		return nil
	}
	ck, err := r.Cookie(a.deviceCookieName())
	if err != nil || len(ck.Value) > 256 {
		return nil
	}
	parts := strings.Split(ck.Value, ".")
	if len(parts) != 6 || parts[0] != deviceCookieVersion {
		return nil
	}
	epoch, err1 := strconv.ParseInt(parts[3], 10, 64)
	exp, err2 := strconv.ParseInt(parts[4], 10, 64)
	if err1 != nil || err2 != nil || len(parts[1]) != 22 || len(parts[2]) != 32 {
		return nil
	}
	if !crypto.ConstantTimeEqual([]byte(a.deviceMAC(parts[1], parts[2], epoch, exp)), []byte(parts[5])) {
		return nil
	}
	if !now.Before(time.Unix(exp, 0)) {
		return nil
	}
	return &deviceCookie{ID: parts[1], Tag: parts[2], Epoch: epoch, Expires: exp}
}

// fits reports whether the cookie was issued for this account at this
// credential. An old credential (changed or reset since) does not fit.
func (d *deviceCookie) fits(accountKey string, credentialSetAt time.Time) bool {
	return d != nil &&
		crypto.ConstantTimeEqual([]byte(d.Tag), []byte(deviceAccountTag(accountKey))) &&
		d.Epoch == credentialSetAt.UTC().UnixNano()
}

// setDeviceCookie issues (or renews) the device cookie of a signed-in account.
// It reuses the presented device id when that cookie fits, so the device's
// history stays one device. A failure to set it never fails the sign-in.
func (a *API) setDeviceCookie(ctx context.Context, w http.ResponseWriter, r *http.Request, tenantID, subject string, now time.Time) {
	l := a.localSignIn
	if l == nil || len(l.cfg.DeviceKey) == 0 {
		return
	}
	cred, found, err := a.store.LocalCredentialFor(ctx, tenantID, subject)
	if err != nil || !found {
		return
	}
	accountKey := privacy.SubjectRef(tenantID, subject)
	id := ""
	if prior := a.presentedDeviceCookie(r, now); prior.fits(accountKey, cred.SetAt) {
		id = prior.ID
	}
	if id == "" {
		if id, err = auth.RandomState(); err != nil {
			return
		}
	}
	exp := now.Add(localDeviceCookieTTL)
	epoch := cred.SetAt.UTC().UnixNano()
	tag := deviceAccountTag(accountKey)
	value := strings.Join([]string{deviceCookieVersion, id, tag, strconv.FormatInt(epoch, 10),
		strconv.FormatInt(exp.Unix(), 10), a.deviceMAC(id, tag, epoch, exp.Unix())}, ".")
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- HttpOnly, SameSite=Strict and (under TLS) Secure with the __Host- prefix are set; the cookie only selects which counter judges a passphrase (CWE-1004)
		Name: a.deviceCookieName(), Value: value, Path: "/", HttpOnly: true,
		Secure: a.auth.Secure, SameSite: http.SameSiteStrictMode, Expires: exp,
	})
}

// Pair keys of the sign-in backoff: one account from one device, or from one
// source network.
func devicePairKey(accountKey, deviceID string) string { return accountKey + "|d|" + deviceID }
func networkPairKey(accountKey, source string) string  { return accountKey + "|n|" + source }
