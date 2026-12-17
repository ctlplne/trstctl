// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"encoding/binary"
	"encoding/hex"
	"errors"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// TestDestination is transient. Only the keyed binding is safe to put
// in the queue. A bare hash of a mailbox would allow guessing addresses.
type TestDestination struct{ digest []byte }

// IdentifyTestDestination frames the actual loaded inputs, including
// routing keys read from files. Do not reopen a file after channel setup.
func IdentifyTestDestination(credential []byte, fields ...string) TestDestination {
	h := crypto.NewSHA256()
	write := func(b []byte) {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(b)))
		_, _ = h.Write(length[:])
		_, _ = h.Write(b)
	}
	write(credential)
	for _, field := range fields {
		value := []byte(field)
		write(value)
		secret.Wipe(value)
	}
	return TestDestination{digest: h.Sum(nil)}
}

// IdentifyLockedTestDestination borrows a paging credential without
// copying it into configuration strings or retaining the borrowed buffer.
func IdentifyLockedTestDestination(key *secret.Buffer, endpoint string) (TestDestination, error) {
	var dst TestDestination
	err := key.Use(func(value []byte) error {
		dst = IdentifyTestDestination(value, endpoint)
		return nil
	})
	return dst, err
}

type testDestinationProvider interface {
	TestDestination() (TestDestination, error)
}

// ChannelTestBindings is an immutable lookup shared by API admission
// and the outbox dispatcher. No destination values cross the API boundary.
type ChannelTestBindings func(string) string

func (b ChannelTestBindings) For(name string) string {
	if b != nil {
		if binding := b(normalizeChannelName(name)); binding != "" {
			return binding
		}
	}
	return ServerChannelBinding
}

func BindServerChannelTests(channels []Notifier, mac func([]byte, []byte) ([]byte, error)) (ChannelTestBindings, error) {
	byName := make(map[string]string, len(channels))
	for _, ch := range channels {
		name := normalizeChannelName(ch.Name())
		if _, ok := byName[name]; ok {
			return nil, errors.New("notify: ambiguous shared test destination")
		}
		binding, err := bindServerChannelTest(ch, mac)
		if err != nil {
			return nil, err
		}
		byName[name] = binding
	}
	return func(name string) string { return byName[name] }, nil
}

// bindServerChannelTest ties the queued command to this channel across
// replicas and restarts. A custom channel without a stable identity can
// only retry tests within the current process. It never gets the MAC key.
func bindServerChannelTest(ch Notifier, mac func([]byte, []byte) ([]byte, error)) (string, error) {
	provider, ok := ch.(testDestinationProvider)
	if !ok || mac == nil {
		random, err := crypto.RandomBytes(32)
		if err != nil {
			return "", err
		}
		return "instance:" + hex.EncodeToString(random), nil
	}
	dst, err := provider.TestDestination()
	if err != nil {
		return "", err
	}
	if len(dst.digest) != 32 {
		return "", errors.New("notify: invalid test destination")
	}
	defer secret.Wipe(dst.digest)
	sum, err := mac([]byte("trstctl.notification.channel-test.v1/"+normalizeChannelName(ch.Name())), dst.digest)
	if err != nil {
		return "", err
	}
	if len(sum) != 32 {
		return "", errors.New("notify: invalid test destination binding")
	}
	return "process:v1:" + hex.EncodeToString(sum), nil
}
